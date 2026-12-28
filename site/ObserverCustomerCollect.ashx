<%@ WebHandler Language="C#" Class="ObserverCustomerCollect" %>
using System;
using System.Collections.Generic;
using System.Configuration;
using System.Data;
using System.Data.SqlClient;
using System.Globalization;
using System.Web;
using System.Web.Services;
using System.Web.Script.Services;
using System.Web.Script.Serialization;
using System.Web.Caching;




public class ObserverCustomerCollect : IHttpHandler {

 HttpContext Context;string ContainerID;string[] registeredFields;
 public bool IsReusable {get{return false;}}
 public void ProcessRequest(HttpContext c){
  Context=c;c.Response.ContentType="application/json";c.Response.TrySkipIisCustomErrors=true;c.Response.SuppressFormsAuthenticationRedirect=true;c.Response.Cache.SetNoStore();c.Response.Headers["X-Content-Type-Options"]="nosniff";
  var serializer=new JavaScriptSerializer{MaxJsonLength=60000,RecursionLimit=20};
  try{
   ContainerID=c.Request.QueryString["container"]??"";
   if(!System.Text.RegularExpressions.Regex.IsMatch(ContainerID,@"^GTM-[A-Z0-9]{4,20}$"))throw new HttpException(403,"Unknown container.");
   using(var cn=new SqlConnection(ConfigurationManager.ConnectionStrings["Observer"].ConnectionString))using(var cmd=cn.CreateCommand()){
    cn.Open();cmd.CommandText="SELECT r.HostnamesJSON,r.IdentityKeysJSON FROM dbo.ObserverRegistration r WHERE r.ContainerID=@id AND r.Status='Authorized' AND EXISTS(SELECT 1 FROM dbo.ObserverLogin l WHERE l.ContainerID=r.ContainerID AND l.IsAuthorized=1)";cmd.Parameters.AddWithValue("@id",ContainerID);using(var reader=cmd.ExecuteReader()){if(!reader.Read())throw new HttpException(403,"Container is not authorized.");AllowedHosts=new HashSet<string>(serializer.Deserialize<string[]>(reader.GetString(0)),StringComparer.OrdinalIgnoreCase);registeredFields=serializer.Deserialize<string[]>(reader.GetString(1));}
   }
   Uri origin;if(!Uri.TryCreate(c.Request.Headers["Origin"]??(c.Request.UrlReferrer==null?null:c.Request.UrlReferrer.GetLeftPart(UriPartial.Authority)),UriKind.Absolute,out origin)||!AllowedOrigin(origin,c.Request.Url))throw new HttpException(403,"Website is not authorized.");
   c.Response.Headers["Access-Control-Allow-Origin"]=origin.GetLeftPart(UriPartial.Authority);c.Response.Headers["Vary"]="Origin";c.Response.Headers["Access-Control-Allow-Methods"]="POST, OPTIONS";c.Response.Headers["Access-Control-Allow-Headers"]="Content-Type";c.Response.Headers["Access-Control-Max-Age"]="600";
   if(c.Request.HttpMethod=="OPTIONS"){c.Response.StatusCode=204;return;}
   if(c.Request.HttpMethod!="POST"||c.Request.ContentLength<1||c.Request.ContentLength>60000)throw new HttpException(400,"Invalid observer request.");
   var envelope=serializer.Deserialize<Envelope>(new System.IO.StreamReader(c.Request.InputStream).ReadToEnd());if(envelope==null)throw new HttpException(400,"Invalid observer request.");
   c.Response.Write(serializer.Serialize(new {d=Collect(envelope.batch)}));
  }catch(HttpException e){c.Response.StatusCode=e.GetHttpCode();c.Response.Write(serializer.Serialize(new {error=e.Message}));}
   catch{c.Response.StatusCode=503;c.Response.Write("{\"error\":\"Collection temporarily unavailable.\"}");}
 }
 public class Envelope {public Batch batch;}

 public class Batch {
  public string SessionID, PageVisitID, TabID, Hostname, PageURL, PageTitle, OpenedAtUtc, CollectorVersion;
  [System.Xml.Serialization.XmlIgnore]
  public Dictionary<string,string> Identifiers;
  public string[] SessionIdentityFields;
  public List<Event> Events;
 }
 public class Event {
  public string EventID, OccurredAtUtc, EventType;
  public long SequenceNumber;
  public decimal ActiveSeconds, AwaySeconds;
  public object Details;
 }
 public class Receipt { public int Accepted; public string PageVisitID; }
 static readonly object Gate = new object();
 static readonly HashSet<string> Types = new HashSet<string>(new string[]{"page_opened","page_checkpoint","page_hidden","page_visible","page_focused","page_blurred","page_left","page_restored","link_clicked","button_clicked","checkbox_changed","input_changed","form_submitted","selection_changed","queue_overflow"});
 static void Require(bool value) { if(!value) throw new HttpException(400,"Invalid observer payload"); }
 static string Text(string value,int max) { Require(value!=null && value.Length<=max); return value; }
 static DateTime Stamp(string value) {
  DateTime time; Require(DateTime.TryParse(value,CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind,out time));
  time=time.ToUniversalTime(); Require(time>DateTime.UtcNow.AddDays(-7) && time<DateTime.UtcNow.AddMinutes(10)); return time;
 }
 static Guid Id(string value) { Guid id; Require(Guid.TryParse(value,out id) && id!=Guid.Empty); return id; }
 static void Add(SqlCommand cmd,string name,SqlDbType type,object value,int size) {
  SqlParameter p=cmd.Parameters.Add(name,type); if(size!=0)p.Size=size; p.Value=value??DBNull.Value;
 }
 static bool SameOrigin(Uri a, Uri b) {return a!=null && b!=null && a.Scheme==b.Scheme && a.Host.Equals(b.Host,StringComparison.OrdinalIgnoreCase) && a.Port==b.Port;}
 HashSet<string> AllowedHosts=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
 public bool AllowedOrigin(Uri origin, Uri destination) {
  return origin!=null && (origin.Scheme=="http" || origin.Scheme=="https") && origin.IsDefaultPort && AllowedHosts.Contains(origin.Host);
 }

 public Receipt Collect(Batch batch) {
  HttpRequest req=Context.Request;
  Require(req.HttpMethod=="POST" && req.ContentLength>0 && req.ContentLength<=60000 && req.ContentType.StartsWith("application/json",StringComparison.OrdinalIgnoreCase));
  Uri origin; string originText=req.Headers["Origin"];
  Require(Uri.TryCreate(originText??(req.UrlReferrer==null?null:req.UrlReferrer.GetLeftPart(UriPartial.Authority)),UriKind.Absolute,out origin) && AllowedOrigin(origin,req.Url));

  string rateAddress=req.UserHostAddress;
  string rateKey="ObserverCustomerRate:"+rateAddress+":"+DateTime.UtcNow.ToString("yyyyMMddHHmm");
  lock(Gate) { int n=(int)(Context.Cache[rateKey]??0); if(n>=120)throw new HttpException(429,"Observer rate limit"); Context.Cache.Insert(rateKey,n+1,null,DateTime.UtcNow.AddMinutes(2),Cache.NoSlidingExpiration); }
  Require(batch!=null && batch.Events!=null && batch.Events.Count>0 && batch.Events.Count<=50);
  if(batch.Identifiers!=null){
   Require(batch.Identifiers.Count<=20);
   foreach(var pair in batch.Identifiers){Text(pair.Key,100);Text(pair.Value??"",256);}

  }
  Guid sid=Id(batch.SessionID), pid=Id(batch.PageVisitID), tab=Id(batch.TabID);
  string host=Text(batch.Hostname,255).ToLowerInvariant(); Require(host==origin.Host.ToLowerInvariant());
  Text(batch.PageTitle??"",300);Text(batch.CollectorVersion,20);
  Uri page;Require(Uri.TryCreate(Text(batch.PageURL,2000),UriKind.Absolute,out page) && SameOrigin(page,origin));
  DateTime opened=Stamp(batch.OpenedAtUtc);
  JavaScriptSerializer serializer=new JavaScriptSerializer();serializer.MaxJsonLength=60000;serializer.RecursionLimit=12;
  // Snapshot the definition once. Older queued batches lack the field.
  string[] keys=batch.SessionIdentityFields;
  if(keys==null)keys=registeredFields;
  Require(keys!=null && keys.Length<=20);
  var distinctKeys=new HashSet<string>(StringComparer.Ordinal);
  foreach(string key in keys)Require(!String.IsNullOrWhiteSpace(key)&&key.Length<=100&&distinctKeys.Add(key));
  string definition=serializer.Serialize(keys);
  List<string> details=new List<string>(); HashSet<long> seqs=new HashSet<long>(); HashSet<Guid> ids=new HashSet<Guid>();
  foreach(Event e in batch.Events) {
   Require(e!=null && Types.Contains(e.EventType) && e.SequenceNumber>0 && seqs.Add(e.SequenceNumber) && ids.Add(Id(e.EventID)));
   DateTime when=Stamp(e.OccurredAtUtc);Require(when>=opened.AddSeconds(-1));
   decimal elapsed=(decimal)Math.Max(0,(when-opened).TotalSeconds)+60;
   Require(e.ActiveSeconds>=0 && e.AwaySeconds>=0 && e.ActiveSeconds+e.AwaySeconds<=elapsed);
   object eventDetails=e.Details??new Dictionary<string,object>();
   if(batch.Identifiers!=null){
    var named=serializer.Deserialize<Dictionary<string,object>>(serializer.Serialize(eventDetails));
    Require(named!=null);named["identifiers"]=batch.Identifiers;eventDetails=named;
   }
   string json=serializer.Serialize(eventDetails);Require(json.Length<=16000);details.Add(json);
  }
  string cs=ConfigurationManager.ConnectionStrings["Observer"].ConnectionString;
  using(SqlConnection conn=new SqlConnection(cs)) {conn.Open();using(SqlTransaction tx=conn.BeginTransaction(IsolationLevel.Serializable)) {
   using(SqlCommand cmd=conn.CreateCommand()) {cmd.Transaction=tx;cmd.CommandTimeout=5;
    Add(cmd,"@container",SqlDbType.VarChar,ContainerID,32);Add(cmd,"@sid",SqlDbType.UniqueIdentifier,sid,0);Add(cmd,"@pid",SqlDbType.UniqueIdentifier,pid,0);Add(cmd,"@tab",SqlDbType.UniqueIdentifier,tab,0);
    Add(cmd,"@host",SqlDbType.NVarChar,host,255);
    Add(cmd,"@url",SqlDbType.NVarChar,batch.PageURL,2000);Add(cmd,"@title",SqlDbType.NVarChar,batch.PageTitle,300);Add(cmd,"@opened",SqlDbType.DateTime2,opened,0);Add(cmd,"@version",SqlDbType.VarChar,batch.CollectorVersion,20);
    cmd.Parameters.Add("@definition",SqlDbType.NVarChar,-1).Value=definition;
    // Browser identity is useful telemetry, not an authentication/authorization credential.
    cmd.CommandText=@"IF EXISTS(SELECT 1 FROM dbo.ObserverSession WITH(UPDLOCK,HOLDLOCK) WHERE SessionID=@sid AND (Hostname<>@host OR ContainerID<>@container)) THROW 50001,'Observer session mismatch',1;
IF NOT EXISTS(SELECT 1 FROM dbo.ObserverSession WITH(UPDLOCK,HOLDLOCK) WHERE SessionID=@sid)
 INSERT dbo.ObserverSession(SessionID,Hostname,StartedAtUtc,LastSeenAtUtc,ContainerID,SessionIdentityFields) VALUES(@sid,@host,@opened,@opened,@container,@definition);
IF EXISTS(SELECT 1 FROM dbo.ObserverPageVisit WITH(UPDLOCK,HOLDLOCK) WHERE PageVisitID=@pid AND (SessionID<>@sid OR TabID<>@tab OR PageURL<>@url)) THROW 50002,'Observer visit mismatch',1;
IF NOT EXISTS(SELECT 1 FROM dbo.ObserverPageVisit WITH(UPDLOCK,HOLDLOCK) WHERE PageVisitID=@pid)
 INSERT dbo.ObserverPageVisit(PageVisitID,SessionID,TabID,Hostname,IdentitySource,PageURL,PageTitle,OpenedAtUtc,LastSeenAtUtc,CollectorVersion)
 VALUES(@pid,@sid,@tab,@host,'browser_reported',@url,@title,@opened,@opened,@version);";
    cmd.ExecuteNonQuery();
    Add(cmd,"@eid",SqlDbType.UniqueIdentifier,Guid.Empty,0);Add(cmd,"@seq",SqlDbType.BigInt,0L,0);Add(cmd,"@when",SqlDbType.DateTime2,opened,0);Add(cmd,"@type",SqlDbType.VarChar,"",50);Add(cmd,"@json",SqlDbType.NVarChar,"",-1);
    Add(cmd,"@active",SqlDbType.Decimal,0m,0);cmd.Parameters["@active"].Precision=18;cmd.Parameters["@active"].Scale=3;
    Add(cmd,"@away",SqlDbType.Decimal,0m,0);cmd.Parameters["@away"].Precision=18;cmd.Parameters["@away"].Scale=3;
    cmd.CommandText=@"IF EXISTS(SELECT 1 FROM dbo.ObserverEvent WITH(UPDLOCK,HOLDLOCK) WHERE EventID=@eid AND (PageVisitID<>@pid OR SequenceNumber<>@seq)) THROW 50003,'Observer event mismatch',1;
IF @type<>'page_checkpoint' AND NOT EXISTS(SELECT 1 FROM dbo.ObserverEvent WITH(UPDLOCK,HOLDLOCK) WHERE EventID=@eid)
 INSERT dbo.ObserverEvent(EventID,PageVisitID,SequenceNumber,OccurredAtUtc,EventType,DetailsJSON) VALUES(@eid,@pid,@seq,@when,@type,@json);
UPDATE dbo.ObserverPageVisit SET LastSeenAtUtc=CASE WHEN LastSeenAtUtc<@when THEN @when ELSE LastSeenAtUtc END,
 LastCollectedAtUtc=SYSUTCDATETIME(),LastSequence=@seq,ActiveSeconds=@active,AwaySeconds=@away,
 ClosedAtUtc=CASE WHEN @type='page_left' THEN @when WHEN @type='page_restored' THEN NULL ELSE ClosedAtUtc END
 WHERE PageVisitID=@pid AND LastSequence<@seq;
UPDATE dbo.ObserverSession SET LastSeenAtUtc=CASE WHEN LastSeenAtUtc<@when THEN @when ELSE LastSeenAtUtc END WHERE SessionID=@sid;";
    for(int i=0;i<batch.Events.Count;i++) {Event e=batch.Events[i];cmd.Parameters["@eid"].Value=Id(e.EventID);cmd.Parameters["@seq"].Value=e.SequenceNumber;cmd.Parameters["@when"].Value=Stamp(e.OccurredAtUtc);cmd.Parameters["@type"].Value=e.EventType;cmd.Parameters["@json"].Value=details[i];cmd.Parameters["@active"].Value=e.ActiveSeconds;cmd.Parameters["@away"].Value=e.AwaySeconds;cmd.ExecuteNonQuery();}
   }tx.Commit();
  }}
  return new Receipt{Accepted=batch.Events.Count,PageVisitID=pid.ToString()};
 }
}
