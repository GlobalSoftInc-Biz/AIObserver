SET LOCK_TIMEOUT 3000;
SET DEADLOCK_PRIORITY LOW;
SET ANSI_NULLS ON;
SET ANSI_PADDING ON;
SET ANSI_WARNINGS ON;
SET ARITHABORT ON;
SET CONCAT_NULL_YIELDS_NULL ON;
SET QUOTED_IDENTIFIER ON;
SET NUMERIC_ROUNDABORT OFF;
IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE object_id=object_id('dbo.ObserverPageVisit') AND name='IX_AO_HostSeen')
 CREATE INDEX IX_AO_HostSeen ON dbo.ObserverPageVisit(Hostname,LastSeenAtUtc) INCLUDE(OpenedAtUtc,SessionID,PageURL,ActiveSeconds,AwaySeconds) WITH(MAXDOP=1,SORT_IN_TEMPDB=ON);
IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE object_id=object_id('dbo.ObserverPageVisit') AND name='IX_AO_Opened')
 CREATE INDEX IX_AO_Opened ON dbo.ObserverPageVisit(OpenedAtUtc,PageVisitID) INCLUDE(Hostname,SessionID,PageURL) WITH(MAXDOP=1,SORT_IN_TEMPDB=ON);
IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE object_id=object_id('dbo.ObserverEvent') AND name='IX_AO_Opening')
 CREATE INDEX IX_AO_Opening ON dbo.ObserverEvent(PageVisitID,SequenceNumber) INCLUDE(DetailsJSON) WHERE EventType='page_opened' WITH(MAXDOP=1,SORT_IN_TEMPDB=ON);
IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE object_id=object_id('dbo.ObserverEvent') AND name='IX_AO_VisitTimeline')
 CREATE INDEX IX_AO_VisitTimeline ON dbo.ObserverEvent(PageVisitID,OccurredAtUtc DESC,SequenceNumber DESC) INCLUDE(EventType) WITH(MAXDOP=1,SORT_IN_TEMPDB=ON);
