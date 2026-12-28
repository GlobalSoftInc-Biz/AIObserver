SET XACT_ABORT ON;
BEGIN TRANSACTION;
IF OBJECT_ID('dbo.ObserverSession') IS NULL
CREATE TABLE dbo.ObserverSession (
 SessionID uniqueidentifier NOT NULL PRIMARY KEY,
 Hostname nvarchar(255) NOT NULL,
 ContainerID varchar(32) NOT NULL, SessionIdentityFields nvarchar(max) NOT NULL,
 StartedAtUtc datetime2(3) NOT NULL,
 LastSeenAtUtc datetime2(3) NOT NULL,
 CollectedAtUtc datetime2(3) NOT NULL DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('dbo.ObserverPageVisit') IS NULL
CREATE TABLE dbo.ObserverPageVisit (
 PageVisitID uniqueidentifier NOT NULL PRIMARY KEY,
 SessionID uniqueidentifier NOT NULL REFERENCES dbo.ObserverSession(SessionID),
 TabID uniqueidentifier NOT NULL,
 Hostname nvarchar(255) NOT NULL,
 IdentitySource varchar(30) NOT NULL,
 PageURL nvarchar(2000) NOT NULL,
 PageTitle nvarchar(300) NULL,
 OpenedAtUtc datetime2(3) NOT NULL,
 LastSeenAtUtc datetime2(3) NOT NULL,
 ClosedAtUtc datetime2(3) NULL,
 CollectedAtUtc datetime2(3) NOT NULL DEFAULT SYSUTCDATETIME(),
 LastCollectedAtUtc datetime2(3) NOT NULL DEFAULT SYSUTCDATETIME(),
 ActiveSeconds decimal(18,3) NOT NULL DEFAULT 0,
 AwaySeconds decimal(18,3) NOT NULL DEFAULT 0,
 LastSequence bigint NOT NULL DEFAULT 0,
 CollectorVersion varchar(20) NOT NULL
);
IF OBJECT_ID('dbo.ObserverEvent') IS NULL
CREATE TABLE dbo.ObserverEvent (
 EventID uniqueidentifier NOT NULL PRIMARY KEY,
 PageVisitID uniqueidentifier NOT NULL REFERENCES dbo.ObserverPageVisit(PageVisitID),
 SequenceNumber bigint NOT NULL,
 OccurredAtUtc datetime2(3) NOT NULL,
 CollectedAtUtc datetime2(3) NOT NULL DEFAULT SYSUTCDATETIME(),
 EventType varchar(50) NOT NULL,
 DetailsJSON nvarchar(max) NOT NULL CHECK(ISJSON(DetailsJSON)=1),
 CONSTRAINT UQ_ObserverEvent_VisitSequence UNIQUE(PageVisitID,SequenceNumber)
);
IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE object_id=OBJECT_ID('dbo.ObserverEvent') AND name='IX_ObserverEvent_TypeTime')
 CREATE INDEX IX_ObserverEvent_TypeTime ON dbo.ObserverEvent(EventType,OccurredAtUtc) INCLUDE(PageVisitID);
IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE object_id=OBJECT_ID('dbo.ObserverPageVisit') AND name='IX_ObserverPageVisit_Session')
 CREATE INDEX IX_ObserverPageVisit_Session ON dbo.ObserverPageVisit(SessionID,OpenedAtUtc);

CREATE INDEX IX_Scope ON dbo.ObserverSession(ContainerID,Hostname,StartedAtUtc);
CREATE TABLE dbo.ObserverRegistration(ContainerID varchar(32) PRIMARY KEY,HostnamesJSON nvarchar(max) NOT NULL,IdentityKeysJSON nvarchar(max) NOT NULL,MeasurementID varchar(32) NOT NULL,Status varchar(20) NOT NULL);
CREATE TABLE dbo.ObserverLogin(Login nvarchar(100) NOT NULL,ContainerID varchar(32) REFERENCES dbo.ObserverRegistration(ContainerID),Salt binary(16) NOT NULL,Verifier binary(32) NOT NULL,IsAuthorized bit NOT NULL,PRIMARY KEY(Login,ContainerID));
CREATE TABLE dbo.ObserverMcpGrant(Kind nvarchar(16) NOT NULL,Digest nvarchar(43) COLLATE Latin1_General_100_BIN2 NOT NULL,Payload nvarchar(max) NOT NULL,ExpiresUtc datetime2 NOT NULL,PRIMARY KEY(Kind,Digest));
CREATE INDEX IX_ObserverMcpExpiry ON dbo.ObserverMcpGrant(ExpiresUtc);
COMMIT;
GO

CREATE OR ALTER PROCEDURE dbo.ObserverUsage
 @Containers nvarchar(max), @StartUtc datetime2, @EndUtc datetime2,
 @Users nvarchar(max), @Pages nvarchar(max), @Hosts nvarchar(max)=NULL,
 @Detail bit=0, @ByHost bit=0, @ByDay bit=0, @Zone sysname=N'UTC',
 @CaseSensitive bit=1, @Offset int=0, @Limit int=500
AS
BEGIN
 SET NOCOUNT ON;
 IF @StartUtc IS NULL OR @EndUtc IS NULL OR @EndUtc<=@StartUtc OR @Offset<0 OR @Limit NOT BETWEEN 1 AND 5000
    THROW 50000,'Invalid interval or detail window',1;
 IF ISNULL(ISJSON(@Containers),0)=0 OR ISNULL(ISJSON(@Users),0)=0 OR ISNULL(ISJSON(@Pages),0)=0
    OR LEFT(LTRIM(@Users),1)<>'[' OR LEFT(LTRIM(@Pages),1)<>'[' OR LEFT(LTRIM(@Containers),1)<>'['
    OR (@Hosts IS NOT NULL AND LEFT(LTRIM(@Hosts),1)<>'[')
    THROW 50001,'Expected arrays',1;
 IF EXISTS(SELECT 1 FROM OPENJSON(@Users) WHERE type<>5 OR NOT EXISTS(SELECT 1 FROM OPENJSON(value)))
 OR EXISTS(SELECT 1 FROM OPENJSON(@Pages) WHERE type<>4 OR NOT EXISTS(SELECT 1 FROM OPENJSON(value)))
    THROW 50002,'Supply identifier objects and path groups',1;
 -- Indexes in the request are the output row and column numbers.
 SELECT convert(int,u.[key]) uid,k.[key] field,k.value val,k.type kind
 INTO #keys FROM OPENJSON(@Users) u CROSS APPLY OPENJSON(u.value) k;
 IF NOT EXISTS(SELECT 1 FROM #keys) OR EXISTS(SELECT 1 FROM #keys WHERE kind NOT IN (1,2,3) OR len(trim(val))=0 OR datalength(val)>512 OR len(field) NOT BETWEEN 1 AND 100)
 OR EXISTS(SELECT 1 FROM #keys GROUP BY uid,field HAVING count(*)>1)
    THROW 50003,'Invalid identifiers',1;
 IF EXISTS(SELECT 1 FROM OPENJSON(@Pages) g CROSS APPLY OPENJSON(g.value) p WHERE p.type<>1 OR left(p.value,1)<>'/' OR datalength(p.value)>4000)
    THROW 50004,'Expected paths starting with slash',1;
 SELECT DISTINCT convert(int,g.[key]) gid,
 (CASE WHEN @CaseSensitive=1 THEN p.value ELSE lower(p.value COLLATE DATABASE_DEFAULT) COLLATE Latin1_General_100_BIN2 END) COLLATE Latin1_General_100_BIN2 path
 INTO #paths FROM OPENJSON(@Pages) g CROSS APPLY OPENJSON(g.value) p;
 IF NOT EXISTS(SELECT 1 FROM #paths) THROW 50005,'No paths',1;
 SELECT p.PageVisitID vid,p.SessionID sid,p.OpenedAtUtc opened,p.Hostname host,g.gid
 INTO #v FROM dbo.ObserverSession s INNER HASH JOIN dbo.ObserverPageVisit p ON p.SessionID=s.SessionID
 CROSS APPLY (SELECT p.PageURL COLLATE Latin1_General_100_BIN2) a(url)
 CROSS APPLY (SELECT CASE WHEN left(url,1)='/' THEN 1 ELSE charindex('/',url,charindex('://',url)+3) END,
 charindex('?',url+'?'),charindex('#',url+'#')) b(pos,q,h)
 CROSS APPLY (SELECT CASE WHEN h<q THEN h ELSE q END) c(stoppos)
 CROSS APPLY (SELECT CASE WHEN pos=0 OR pos>=stoppos THEN '/' ELSE substring(url,pos,stoppos-pos) END) d(path)
 INNER HASH JOIN #paths g ON g.path=(CASE WHEN @CaseSensitive=1 THEN d.path ELSE lower(d.path COLLATE DATABASE_DEFAULT) COLLATE Latin1_General_100_BIN2 END) COLLATE Latin1_General_100_BIN2
 WHERE s.ContainerID IN (SELECT value FROM OPENJSON(@Containers))
 AND (@Hosts IS NULL OR p.Hostname IN (SELECT value FROM OPENJSON(@Hosts)))
 AND p.OpenedAtUtc>=@StartUtc AND p.OpenedAtUtc<@EndUtc OPTION(RECOMPILE,MAXDOP 1);
 CREATE CLUSTERED INDEX v ON #v(vid);
 -- Match all supplied fields on the same opening event, never different identities in a session.
 SELECT v.vid,JSON_QUERY(CASE WHEN ISJSON(e.DetailsJSON)=1 THEN e.DetailsJSON END,'$.identifiers') COLLATE Latin1_General_100_BIN2 js
 INTO #j FROM (SELECT DISTINCT vid FROM #v) v INNER LOOP JOIN dbo.ObserverEvent e WITH(FORCESEEK)
 ON e.PageVisitID=v.vid AND e.SequenceNumber=1 AND e.EventType='page_opened' OPTION(MAXDOP 1);
 IF (SELECT count(*) FROM #j)<(SELECT count(DISTINCT vid) FROM #v)
 BEGIN
 CREATE UNIQUE CLUSTERED INDEX j ON #j(vid);
 -- Older or alternate collectors can submit the opening later in the sequence.
 INSERT #j(vid,js)
 SELECT v.vid,JSON_QUERY(CASE WHEN ISJSON(e.DetailsJSON)=1 THEN e.DetailsJSON END,'$.identifiers')
 FROM (SELECT vid FROM #v EXCEPT SELECT vid FROM #j) v
 CROSS APPLY (SELECT TOP(1) DetailsJSON FROM dbo.ObserverEvent x WITH(FORCESEEK)
 WHERE x.PageVisitID=v.vid AND x.EventType='page_opened' ORDER BY x.SequenceNumber) e OPTION(MAXDOP 1);
 END;
 SELECT v.js,k.uid INTO #matched FROM (SELECT DISTINCT js FROM #j) v CROSS APPLY OPENJSON(v.js) j
 INNER HASH JOIN (SELECT *,count(*) OVER(PARTITION BY uid) n FROM #keys) k
 ON k.field COLLATE Latin1_General_100_BIN2=j.[key] COLLATE Latin1_General_100_BIN2
 AND (CASE WHEN @CaseSensitive=1 THEN k.val ELSE lower(k.val COLLATE DATABASE_DEFAULT) COLLATE Latin1_General_100_BIN2 END) COLLATE Latin1_General_100_BIN2
 = (CASE WHEN @CaseSensitive=1 THEN j.value ELSE lower(j.value COLLATE DATABASE_DEFAULT) COLLATE Latin1_General_100_BIN2 END) COLLATE Latin1_General_100_BIN2
 WHERE j.type IN (1,2,3) AND datalength(k.val)=datalength(j.value)
 GROUP BY v.js,k.uid,k.n HAVING count(DISTINCT k.field)=k.n OPTION(RECOMPILE,MAXDOP 1);
 SELECT DISTINCT j.vid,m.uid INTO #matches FROM #j j INNER HASH JOIN #matched m ON m.js=j.js OPTION(MAXDOP 1);
 IF @Detail=1
 BEGIN
 SELECT m.uid,v.gid,v.host,v.opened,v.sid,v.vid,left(p.PageURL,patindex('%[?#]%',p.PageURL+'?')-1) url
 FROM #matches m JOIN #v v ON v.vid=m.vid JOIN dbo.ObserverPageVisit p ON p.PageVisitID=v.vid
 ORDER BY v.opened,v.vid,m.uid,v.gid OFFSET @Offset ROWS FETCH NEXT @Limit ROWS ONLY;
 RETURN;
 END;
 -- Sparse output. Missing pairs are zero in the supplied grid.
 SELECT m.uid,v.gid,b.hostname,convert(char(10),b.localday,23) localday,count_big(*) openings,count(DISTINCT v.sid) sessions,min(v.opened) firstUtc,max(v.opened) lastUtc
 FROM #matches m JOIN #v v ON v.vid=m.vid
 CROSS APPLY (SELECT CASE WHEN @ByHost=1 THEN v.host END,CASE WHEN @ByDay=1 THEN convert(date,v.opened AT TIME ZONE 'UTC' AT TIME ZONE @Zone) END) b(hostname,localday)
 GROUP BY m.uid,v.gid,b.hostname,b.localday ORDER BY m.uid,v.gid,b.hostname,b.localday OPTION(RECOMPILE,MAXDOP 1);
END
