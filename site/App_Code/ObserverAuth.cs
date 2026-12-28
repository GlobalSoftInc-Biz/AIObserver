using System.Collections.Generic;
using System.Data.SqlClient;
using System.Security.Cryptography;

public static class ObserverAuth {
 public static List<string> Check(SqlCommand cmd,string login,string password) {
  var ids=new List<string>();
  cmd.CommandText="SELECT ContainerID,Salt,Verifier FROM dbo.ObserverLogin WHERE Login=@login AND IsAuthorized=1";
  cmd.Parameters.AddWithValue("@login",login);
  using(var r=cmd.ExecuteReader()) while(r.Read()) {
   using(var k=new Rfc2898DeriveBytes(password,(byte[])r[1],600000,HashAlgorithmName.SHA256)){
    var a=k.GetBytes(32);
    var b=(byte[])r[2];
    int diff=0;
    for(int i=0;i<32;i++) diff|=a[i]^b[i];
    if(diff==0) ids.Add(r.GetString(0));
   }
  }
  return ids;
 }
}
