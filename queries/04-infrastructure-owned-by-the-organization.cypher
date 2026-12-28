// Infrastructure attributable to the organization: domains it owns, the
// subdomains beneath them, the addresses everything resolves to, and the
// services identified on those addresses. OS_OwnsDomain is the attribution
// root, so every path here belongs to the target by documented ownership
// rather than by proximity.
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets); the path
// shape is what the Explore canvas draws, shortest first.
OPTIONAL MATCH p = (org:OS_Org)-[:OS_OwnsDomain|OS_ResolvesTo|OS_IssuedCertFor|OS_HostsService*1..5]->(infra)
WHERE any(k IN labels(infra) WHERE k IN ["OS_Domain", "OS_Subdomain", "OS_IPAddress"])
RETURN p
ORDER BY length(p)
LIMIT 100
