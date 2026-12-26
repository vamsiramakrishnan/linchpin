GRAPH ServicePaths
MATCH p = ANY SHORTEST
  (src:Service WHERE src.ScopeId = @scope_id AND src.ViewId = @view_id
                 AND src.ServiceId = @consumer_id)
  -[:Observed]->{1,4}
  (dst:Service WHERE dst.ScopeId = @scope_id AND dst.ViewId = @view_id
                 AND dst.ServiceId = @provider_id)
RETURN ARRAY(SELECT n.ServiceId FROM UNNEST(NODES(p)) AS n WITH OFFSET i ORDER BY i) AS services,
       ARRAY(SELECT e.Kind FROM UNNEST(EDGES(p)) AS e WITH OFFSET i ORDER BY i) AS kinds,
       ARRAY(SELECT e.ProofId FROM UNNEST(EDGES(p)) AS e WITH OFFSET i ORDER BY i) AS proofs
