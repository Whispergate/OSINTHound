// DNS reality check: which domains and subdomains resolved to which
// addresses during collection. Resolutions age, so each edge carries the
// retrieval timestamp in its evidence; stale resolutions are recon context,
// not live infrastructure.
OPTIONAL MATCH p = (d)-[r:OS_ResolvesTo]->(ip:OS_IPAddress)
WHERE d:OS_Domain OR d:OS_Subdomain
RETURN p
ORDER BY length(p)
LIMIT 250
