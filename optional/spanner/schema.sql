CREATE TABLE ServiceNode (
  ScopeId STRING(64) NOT NULL,
  ViewId STRING(64) NOT NULL,
  ServiceId STRING(512) NOT NULL
) PRIMARY KEY (ScopeId, ViewId, ServiceId);

CREATE TABLE ServiceObservation (
  ScopeId STRING(64) NOT NULL,
  ViewId STRING(64) NOT NULL,
  ConsumerId STRING(512) NOT NULL,
  ProviderId STRING(512) NOT NULL,
  Kind STRING(24) NOT NULL,
  ProofId STRING(64) NOT NULL,
  CONSTRAINT ValidObservation CHECK (Kind IN ('observed_rpc', 'observed_event')),
  FOREIGN KEY (ScopeId, ViewId, ConsumerId)
    REFERENCES ServiceNode (ScopeId, ViewId, ServiceId),
  FOREIGN KEY (ScopeId, ViewId, ProviderId)
    REFERENCES ServiceNode (ScopeId, ViewId, ServiceId)
) PRIMARY KEY (ScopeId, ViewId, ConsumerId, ProviderId, Kind);

CREATE PROPERTY GRAPH ServicePaths
  NODE TABLES (ServiceNode LABEL Service)
  EDGE TABLES (
    ServiceObservation
      SOURCE KEY (ScopeId, ViewId, ConsumerId)
        REFERENCES ServiceNode (ScopeId, ViewId, ServiceId)
      DESTINATION KEY (ScopeId, ViewId, ProviderId)
        REFERENCES ServiceNode (ScopeId, ViewId, ServiceId)
      LABEL Observed
  );
