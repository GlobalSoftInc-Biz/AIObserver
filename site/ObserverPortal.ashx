<%@ WebHandler Language="C#" Class="ObserverPortal" %>

using System;
using System.Collections.Generic;
using System.Configuration;
using System.Data;
using System.Data.SqlClient;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Web;
using System.Web.Caching;
using System.Web.Script.Serialization;

// Separate read-only portal. Collection services and their configuration are untouched.
public class ObserverPortal : IHttpHandler {
 const string CookieName="AIObserverAccess";
 class Access { public string Login,Csrf;public List<string> Containers; }
 static readonly object Gate=new object();
 public bool IsReusable {get{return false;}}
 JavaScriptSerializer json=new JavaScriptSerializer{MaxJsonLength=64*1024*1024,RecursionLimit=40};
 public void ProcessRequest(HttpContext c){
  c.Response.ContentType="application/json";c.Response.Cache.SetCacheability(HttpCacheability.NoCache);c.Response.Cache.SetNoStore();
  c.Response.TrySkipIisCustomErrors=true;c.Response.SuppressFormsAuthenticationRedirect=true;
  c.Response.Headers.Remove("Access-Control-Allow-Origin");c.Response.AddHeader("X-Content-Type-Options","nosniff");
  try{
   if(!c.Request.IsSecureConnection){Fail(c,400,"Use HTTPS to sign in.");return;}
   string op=c.Request.QueryString["action"]??"me";
   if(op=="login"){Login(c);return;}
   var cookie=c.Request.Cookies[CookieName];string token=cookie==null?"":cookie.Value;
   Access access=token.Length==64?HttpRuntime.Cache["ObserverPortal:"+token] as Access:null;
   if(access==null){Fail(c,401,"Please sign in.");return;}
   if(op=="logout"){
    if(!SameOriginPost(c)||c.Request.Headers["X-Observer-CSRF"]!=access.Csrf){Fail(c,403,"Request not allowed.");return;}
    HttpRuntime.Cache.Remove("ObserverPortal:"+token);SetCookie(c,"",true);Write(c,new{ok=true});return;
   }
   if(c.Request.HttpMethod!="GET"){Fail(c,405,"Method not allowed.");return;}
   using(var cn=Connect()){
    // Recheck membership on each request; never accept a container from the browser.
    var allowed=new List<string>();using(var cmd=cn.CreateCommand()){
     cmd.CommandText="SELECT DISTINCT ContainerID FROM dbo.ObserverLogin WHERE [Login]=@login AND IsAuthorized=1";cmd.Parameters.AddWithValue("@login",access.Login);
     using(var r=cmd.ExecuteReader()){while(r.Read()){string id=r.GetString(0);if(access.Containers.Contains(id))allowed.Add(id);}}
    }
    if(allowed.Count==0){HttpRuntime.Cache.Remove("ObserverPortal:"+token);Fail(c,403,"No container access is assigned.");return;}
    if(op=="me"){
     var hosts=new List<string>();using(var cmd=cn.CreateCommand()){string scope=Scope(cmd,allowed);cmd.CommandText="SELECT DISTINCT p.Hostname FROM dbo.ObserverPageVisit p JOIN dbo.ObserverSession s ON s.SessionID=p.SessionID WHERE s.ContainerID IN ("+scope+") ORDER BY p.Hostname";using(var r=cmd.ExecuteReader()){while(r.Read())hosts.Add(r.GetString(0));}}
     var now=TimeZoneInfo.ConvertTimeFromUtc(DateTime.UtcNow,TimeZoneInfo.FindSystemTimeZoneById("Eastern Standard Time"));
     Write(c,new{login=access.Login,containers=allowed,csrf=access.Csrf,hosts=hosts,from=now.AddDays(-6).ToString("yyyy-MM-dd"),through=now.ToString("yyyy-MM-dd")});return;
    }
    if(op=="installation"){
     using(var cmd=cn.CreateCommand()){string scope=Scope(cmd,allowed);cmd.CommandText="SELECT ContainerID,MeasurementID,HostnamesJSON,IdentityKeysJSON FROM dbo.ObserverRegistration WHERE Status='Authorized' AND ContainerID IN ("+scope+")";Write(c,new{sites=Read(cmd)[0]});return;}
    }
    if(op=="sessions"){Sessions(c,cn,allowed);return;}
    if(op=="journey"){Journey(c,cn,allowed);return;}
    Fail(c,404,"Unknown request.");
   }
  }catch(ArgumentException){Fail(c,400,"Check the requested filters.");}
   catch{Fail(c,503,"Activity is temporarily unavailable. Please try again.");}
 }
 SqlConnection Connect(){var cn=new SqlConnection(ConfigurationManager.ConnectionStrings["Observer"].ConnectionString);cn.Open();return cn;}
 static string Random(){byte[] b=new byte[32];using(var rng=RandomNumberGenerator.Create())rng.GetBytes(b);return BitConverter.ToString(b).Replace("-","").ToLowerInvariant();}
 static bool SameOriginPost(HttpContext c){Uri o;return c.Request.HttpMethod=="POST"&&Uri.TryCreate(c.Request.Headers["Origin"],UriKind.Absolute,out o)&&o.Scheme==c.Request.Url.Scheme&&o.Host.Equals(c.Request.Url.Host,StringComparison.OrdinalIgnoreCase)&&o.Port==c.Request.Url.Port;}
 void SetCookie(HttpContext c,string value,bool expire){var cookie=new HttpCookie(CookieName,value){HttpOnly=true,Secure=true,Path="/",SameSite=SameSiteMode.Strict};if(expire)cookie.Expires=DateTime.UtcNow.AddDays(-1);c.Response.Cookies.Add(cookie);}
 void Login(HttpContext c){
  if(!SameOriginPost(c)||!c.Request.ContentType.StartsWith("application/json",StringComparison.OrdinalIgnoreCase)){Fail(c,403,"Request not allowed.");return;}
  if(c.Request.ContentLength<1||c.Request.ContentLength>4096){Fail(c,400,"Invalid login request.");return;}
  string key="ObserverPortalAttempts:"+c.Request.UserHostAddress;
  lock(Gate){int attempts=(int)(HttpRuntime.Cache[key]??0);if(attempts>=10){Fail(c,429,"Too many attempts. Please wait one minute.");return;}HttpRuntime.Cache.Insert(key,attempts+1,null,DateTime.UtcNow.AddMinutes(1),Cache.NoSlidingExpiration);}
  Dictionary<string,string> body;try{body=json.Deserialize<Dictionary<string,string>>(new System.IO.StreamReader(c.Request.InputStream).ReadToEnd());}catch{Fail(c,400,"Invalid login request.");return;}
  string login,password;if(body==null||!body.TryGetValue("login",out login)||!body.TryGetValue("password",out password)||login==null||password==null||login.Length>100||password.Length>256){Fail(c,400,"Enter your login and password.");return;}
  var ids=new List<string>();using(var cn=Connect())using(var cmd=cn.CreateCommand()){
   ids.AddRange(ObserverAuth.Check(cmd,login,password));
  }
  if(ids.Count==0){Fail(c,401,"The login or password is incorrect.");return;}
  var previous=c.Request.Cookies[CookieName];if(previous!=null)HttpRuntime.Cache.Remove("ObserverPortal:"+previous.Value);
  string token=Random();var access=new Access{Login=login,Containers=ids,Csrf=Random()};HttpRuntime.Cache.Insert("ObserverPortal:"+token,access,null,DateTime.UtcNow.AddHours(8),Cache.NoSlidingExpiration);SetCookie(c,token,false);HttpRuntime.Cache.Remove(key);Write(c,new{ok=true});
 }
 static string Scope(SqlCommand cmd,List<string> ids){var names=new List<string>();for(int i=0;i<ids.Count;i++){string n="@container"+i;names.Add(n);cmd.Parameters.Add(n,SqlDbType.VarChar,32).Value=ids[i];}return String.Join(",",names);}
 static DateTime Day(string value){DateTime day;if(!DateTime.TryParseExact(value,"yyyy-MM-dd",CultureInfo.InvariantCulture,DateTimeStyles.None,out day))throw new ArgumentException();return day;}
 static string Like(string s){return "%"+s.Replace("[","[[]").Replace("%","[%]").Replace("_","[_]")+"%";}
 List<List<Dictionary<string,object>>> Read(SqlCommand cmd){
  cmd.CommandTimeout=30;var sets=new List<List<Dictionary<string,object>>>();using(var r=cmd.ExecuteReader()){do{var rows=new List<Dictionary<string,object>>();while(r.Read()){var row=new Dictionary<string,object>();for(int i=0;i<r.FieldCount;i++){object v=r.IsDBNull(i)?null:r.GetValue(i);if(v is DateTime)v=((DateTime)v).ToString("yyyy-MM-ddTHH:mm:ss.fff",CultureInfo.InvariantCulture)+"Z";if(v is Guid)v=v.ToString();row[r.GetName(i)]=v;}rows.Add(row);}sets.Add(rows);}while(r.NextResult());}return sets;
 }
 void Sessions(HttpContext c,SqlConnection cn,List<string> ids){
  var zone=TimeZoneInfo.FindSystemTimeZoneById("Eastern Standard Time");DateTime from=Day(c.Request.QueryString["from"]),through=Day(c.Request.QueryString["through"]);if(through<from||through-from>TimeSpan.FromDays(366))throw new ArgumentException();
  string host=c.Request.QueryString["host"]??"",search=c.Request.QueryString["search"]??"",sort=c.Request.QueryString["sort"]??"recent";if(host.Length>255||search.Length>256)throw new ArgumentException();int offset;if(!Int32.TryParse(c.Request.QueryString["offset"]??"0",out offset)||offset<0)throw new ArgumentException();
  using(var cmd=cn.CreateCommand()){
   string scope=Scope(cmd,ids);cmd.Parameters.AddWithValue("@from",TimeZoneInfo.ConvertTimeToUtc(from,zone));cmd.Parameters.AddWithValue("@until",TimeZoneInfo.ConvertTimeToUtc(through.AddDays(1),zone));cmd.Parameters.AddWithValue("@host",host);cmd.Parameters.AddWithValue("@search",search);cmd.Parameters.AddWithValue("@like",Like(search));cmd.Parameters.AddWithValue("@offset",offset);
   string order=sort=="actions"?"actions DESC,last DESC":sort=="duration"?"active DESC,last DESC":"last DESC";
   cmd.CommandText=@"SET NOCOUNT ON;
SELECT p.PageVisitID,p.SessionID,p.OpenedAtUtc,p.LastSeenAtUtc,p.PageURL,p.ActiveSeconds,p.AwaySeconds INTO #p
FROM dbo.ObserverPageVisit p JOIN dbo.ObserverSession s ON s.SessionID=p.SessionID
WHERE s.ContainerID IN ("+scope+@") AND p.LastSeenAtUtc>=@from AND p.OpenedAtUtc<@until AND (@host='' OR p.Hostname=@host) OPTION(RECOMPILE);
CREATE UNIQUE CLUSTERED INDEX visits ON #p(PageVisitID);
IF @search<>'' BEGIN
 SELECT DISTINCT SessionID INTO #candidate FROM #p;
 CREATE UNIQUE CLUSTERED INDEX candidates ON #candidate(SessionID);
 DELETE c FROM #candidate c WHERE NOT EXISTS(
 SELECT 1 FROM dbo.ObserverPageVisit v JOIN dbo.ObserverEvent e WITH(FORCESEEK) ON e.PageVisitID=v.PageVisitID
 WHERE v.SessionID=c.SessionID AND JSON_QUERY(CASE WHEN ISJSON(e.DetailsJSON)=1 THEN e.DetailsJSON END,'$.identifiers') LIKE @like) OPTION(RECOMPILE);
 DELETE p FROM #p p WHERE NOT EXISTS(SELECT 1 FROM #candidate c WHERE c.SessionID=p.SessionID);
END;
SELECT e.PageVisitID,e.EventType,e.OccurredAtUtc,e.SequenceNumber INTO #events FROM #p p
JOIN dbo.ObserverEvent e WITH(FORCESEEK) ON e.PageVisitID=p.PageVisitID OPTION(RECOMPILE);
SELECT PageVisitID,EventType INTO #e FROM #events WHERE OccurredAtUtc>=@from AND OccurredAtUtc<@until;
CREATE CLUSTERED INDEX actionsByPage ON #e(PageVisitID);
SELECT s.SessionID id,s.ContainerID container,s.Hostname host,s.StartedAtUtc start,MAX(p.LastSeenAtUtc) last,COUNT(*) pages,SUM(p.ActiveSeconds) active,SUM(p.AwaySeconds) away,
 (SELECT COUNT(*) FROM #e e JOIN #p ep ON ep.PageVisitID=e.PageVisitID WHERE ep.SessionID=s.SessionID AND e.EventType IN ('link_clicked','button_clicked','input_changed','checkbox_changed','selection_changed','form_submitted')) actions
INTO #summary FROM dbo.ObserverSession s JOIN #p p ON p.SessionID=s.SessionID GROUP BY s.SessionID,s.ContainerID,s.Hostname,s.StartedAtUtc;
SELECT COUNT(*) sessions,ISNULL(SUM(pages),0) pages,ISNULL(SUM(actions),0) actions,ISNULL(SUM(active),0) active,ISNULL(SUM(away),0) away FROM #summary;
SELECT q.*,COALESCE(recent.identifiers,j.identifiers) identifiers,(SELECT s.SessionIdentityFields FROM dbo.ObserverSession s WHERE s.SessionID=q.id) sessionIdentityFields FROM #summary q
OUTER APPLY(SELECT TOP(1) e.EventID FROM dbo.ObserverPageVisit v JOIN dbo.ObserverEvent e WITH(FORCESEEK) ON e.PageVisitID=v.PageVisitID
WHERE v.SessionID=q.id ORDER BY e.OccurredAtUtc DESC,e.SequenceNumber DESC) newest
OUTER APPLY(SELECT i.identifiers FROM dbo.ObserverEvent e
CROSS APPLY(SELECT JSON_QUERY(CASE WHEN ISJSON(e.DetailsJSON)=1 THEN e.DetailsJSON END,'$.identifiers')) i(identifiers)
WHERE e.EventID=newest.EventID AND EXISTS(SELECT 1 FROM OPENJSON(i.identifiers) jv WHERE NULLIF(LTRIM(RTRIM(CONVERT(nvarchar(4000),jv.value))), '') IS NOT NULL)) recent
OUTER APPLY(SELECT TOP(1) i.identifiers FROM dbo.ObserverPageVisit v JOIN dbo.ObserverEvent e WITH(FORCESEEK) ON e.PageVisitID=v.PageVisitID
CROSS APPLY(SELECT JSON_QUERY(CASE WHEN ISJSON(e.DetailsJSON)=1 THEN e.DetailsJSON END,'$.identifiers')) i(identifiers)
WHERE recent.identifiers IS NULL AND v.SessionID=q.id AND EXISTS(SELECT 1 FROM OPENJSON(i.identifiers) jv WHERE NULLIF(LTRIM(RTRIM(CONVERT(nvarchar(4000),jv.value))), '') IS NOT NULL) ORDER BY e.OccurredAtUtc DESC,e.SequenceNumber DESC) j ORDER BY "+order+@",id;
SELECT CONVERT(varchar(10),(OpenedAtUtc AT TIME ZONE 'UTC') AT TIME ZONE 'Eastern Standard Time',23) day,COUNT(*) visits FROM #p GROUP BY CONVERT(varchar(10),(OpenedAtUtc AT TIME ZONE 'UTC') AT TIME ZONE 'Eastern Standard Time',23) ORDER BY day;
SELECT EventType type,COUNT(*) count FROM #e WHERE EventType IN ('link_clicked','button_clicked','input_changed','checkbox_changed','selection_changed','form_submitted') GROUP BY EventType ORDER BY count DESC;
SELECT TOP(10) PageURL url,COUNT(*) visits FROM #p GROUP BY PageURL ORDER BY visits DESC;
SELECT PageVisitID id,SessionID session,OpenedAtUtc opened,LastSeenAtUtc last FROM #p;
SELECT e.PageVisitID page,e.OccurredAtUtc at,e.SequenceNumber sequence,e.EventType type FROM #events e WHERE e.EventType IN ('page_hidden','page_visible','page_blurred','page_focused','page_left','page_restored');";
   var sets=Read(cmd);
   DateTime lo=TimeZoneInfo.ConvertTimeToUtc(from,zone),hi=TimeZoneInfo.ConvertTimeToUtc(through.AddDays(1),zone);
   var bySession=new Dictionary<string,List<Span>>();
   var events=sets[6].GroupBy(x=>Convert.ToString(x["page"])).ToDictionary(x=>x.Key,x=>x.ToList());
   foreach(var p in sets[5]){string sid=Convert.ToString(p["session"]),pid=Convert.ToString(p["id"]);if(!bySession.ContainsKey(sid))bySession[sid]=new List<Span>();List<Dictionary<string,object>> ev;events.TryGetValue(pid,out ev);bySession[sid].AddRange(Intervals(p,ev??new List<Dictionary<string,object>>(),lo,hi));}
   foreach(var row in sets[1]){var spans=bySession[Convert.ToString(row["id"])];row["active"]=spans.Where(x=>x.Active).Sum(x=>x.Seconds);row["away"]=spans.Where(x=>!x.Active).Sum(x=>x.Seconds);}
   sets[0][0]["active"]=sets[1].Sum(x=>Convert.ToDouble(x["active"]));sets[0][0]["away"]=sets[1].Sum(x=>Convert.ToDouble(x["away"]));
   foreach(var item in sets[1])DecodeFields(item);
   var users=new List<object>();
   foreach(var group in sets[1].GroupBy(x=>IdentityKey(x))){var first=group.First();var spans=group.SelectMany(x=>bySession[Convert.ToString(x["id"])]).ToList();double foreground=UnionSeconds(spans.Where(x=>x.Active)),total=UnionSeconds(spans);users.Add(new{sessionIdentityFields=first["sessionIdentityFields"],identifiers=first["identifiers"],host=first["host"],sessions=group.Count(),pages=group.Sum(x=>Convert.ToInt32(x["pages"])),actions=group.Sum(x=>Convert.ToInt32(x["actions"])),active=foreground,away=Math.Max(0,total-foreground),first=group.Min(x=>Convert.ToString(x["start"])),last=group.Max(x=>Convert.ToString(x["last"])),journeys=group.OrderByDescending(x=>Convert.ToString(x["start"])).ToList()});}
   var ordered=sort=="actions"?sets[1].OrderByDescending(x=>Convert.ToDouble(x["actions"])):sort=="duration"?sets[1].OrderByDescending(x=>Convert.ToDouble(x["active"])):sets[1].OrderByDescending(x=>Convert.ToString(x["last"]));
   Write(c,new{metrics=sets[0][0],sessions=ordered.ThenBy(x=>Convert.ToString(x["id"])).Skip(offset).Take(100),users=users,daily=sets[2],actions=sets[3],pages=sets[4],offset=offset,fetchedUtc=DateTime.UtcNow.ToString("o")});
  }
 }
 void Journey(HttpContext c,SqlConnection cn,List<string> ids){
  Guid id;if(!Guid.TryParse(c.Request.QueryString["id"],out id))throw new ArgumentException();
  using(var cmd=cn.CreateCommand()){
   string scope=Scope(cmd,ids);cmd.Parameters.AddWithValue("@id",id);
   cmd.CommandText=@"SELECT SessionID id,SessionIdentityFields sessionIdentityFields,Hostname host,StartedAtUtc start,LastSeenAtUtc last FROM dbo.ObserverSession WHERE SessionID=@id AND ContainerID IN ("+scope+@");
SELECT p.PageVisitID id,p.SessionID session,p.TabID tab,p.Hostname host,p.PageURL url,p.PageTitle title,p.OpenedAtUtc opened,p.LastSeenAtUtc last,p.ClosedAtUtc closed,p.ActiveSeconds active,p.AwaySeconds away,p.LastSequence sequence FROM dbo.ObserverPageVisit p JOIN dbo.ObserverSession s ON s.SessionID=p.SessionID WHERE s.SessionID=@id AND s.ContainerID IN ("+scope+@") ORDER BY p.OpenedAtUtc,p.PageVisitID;
SELECT e.EventID id,e.PageVisitID page,e.SequenceNumber sequence,e.OccurredAtUtc at,e.EventType type,e.DetailsJSON details FROM dbo.ObserverEvent e JOIN dbo.ObserverPageVisit p ON p.PageVisitID=e.PageVisitID JOIN dbo.ObserverSession s ON s.SessionID=p.SessionID WHERE s.SessionID=@id AND s.ContainerID IN ("+scope+@") ORDER BY e.OccurredAtUtc,e.SequenceNumber;";
   var sets=Read(cmd);if(sets[0].Count==0){Fail(c,404,"Session not found.");return;}
   DecodeFields(sets[0][0]);
   var eventMap=sets[2].GroupBy(x=>Convert.ToString(x["page"])).ToDictionary(x=>x.Key,x=>x.ToList());
   foreach(var p in sets[1]){List<Dictionary<string,object>> ev;eventMap.TryGetValue(Convert.ToString(p["id"]),out ev);var spans=Intervals(p,ev??new List<Dictionary<string,object>>(),DateTime.MinValue,DateTime.MaxValue);p["active"]=spans.Where(x=>x.Active).Sum(x=>x.Seconds);p["away"]=spans.Where(x=>!x.Active).Sum(x=>x.Seconds);}
   foreach(var row in sets[2]){try{row["details"]=json.DeserializeObject(Convert.ToString(row["details"]));}catch{row["details"]=new Dictionary<string,object>();}}
   Write(c,new{session=sets[0][0],pages=sets[1],events=sets[2]});
  }
 }

 public class Span {public DateTime Start,End;public bool Active;public double Seconds{get{return (End-Start).TotalSeconds;}}}
 static DateTime At(object value){return DateTime.Parse(Convert.ToString(value),CultureInfo.InvariantCulture,DateTimeStyles.AdjustToUniversal|DateTimeStyles.AssumeUniversal);}
 // Historical events lack initial focus state and checkpoint counters. Reconstruct, never extrapolate past last observation.
 public static List<Span> Intervals(Dictionary<string,object> p,List<Dictionary<string,object>> events,DateTime lo,DateTime hi){
  var result=new List<Span>();DateTime cursor=At(p["opened"]),end=At(p["last"]);if(end>DateTime.UtcNow)end=DateTime.UtcNow;
  bool visible=true,focused=true,present=true;
  foreach(var e in events.OrderBy(x=>At(x["at"])).ThenBy(x=>Convert.ToInt32(x["sequence"]))){DateTime t=At(e["at"]);if(t<cursor||t>end)continue;AddSpan(result,cursor,t,present,visible&&focused,lo,hi);cursor=t;string type=Convert.ToString(e["type"]);switch(type){case "page_hidden":visible=false;break;case "page_visible":visible=true;break;case "page_blurred":focused=false;break;case "page_focused":focused=true;break;case "page_left":present=false;break;case "page_restored":present=true;visible=true;focused=true;break;}}
  AddSpan(result,cursor,end,present,visible&&focused,lo,hi);return result;
 }
 static void AddSpan(List<Span> list,DateTime start,DateTime end,bool present,bool active,DateTime lo,DateTime hi){if(start<lo)start=lo;if(end>hi)end=hi;if(present&&end>start)list.Add(new Span{Start=start,End=end,Active=active});}
 public static double UnionSeconds(IEnumerable<Span> spans){DateTime start=DateTime.MinValue,end=DateTime.MinValue;double total=0;foreach(var s in spans.OrderBy(x=>x.Start)){if(s.Start>end){total+=(end-start).TotalSeconds;start=s.Start;end=s.End;}else if(s.End>end)end=s.End;}return total+(end-start).TotalSeconds;}
 void DecodeFields(Dictionary<string,object> row){
  try{row["sessionIdentityFields"]=json.Deserialize<string[]>(Convert.ToString(row["sessionIdentityFields"]))??new string[0];}
  catch{row["sessionIdentityFields"]=new string[0];}
 }
 string IdentityKey(Dictionary<string,object> row){
  var fields=new SortedDictionary<string,string>(StringComparer.Ordinal);
  var keys=(string[])row["sessionIdentityFields"];
  try{
   var values=json.Deserialize<Dictionary<string,object>>(Convert.ToString(row["identifiers"]));
   foreach(string name in keys){
    object value;
    fields[name]=values!=null&&values.TryGetValue(name,out value)?Convert.ToString(value):"";
   }
  }catch{fields.Clear();}
  object identity=fields.Values.Any(v=>!String.IsNullOrWhiteSpace(v))?(object)fields:row["id"];
  return json.Serialize(new object[]{row["container"],row["host"],identity});
 }
 void Write(HttpContext c,object value){c.Response.Write(json.Serialize(value));}
 void Fail(HttpContext c,int code,string message){c.Response.StatusCode=code==401?403:code;Write(c,new{error=message,signIn=code==401});}
}
