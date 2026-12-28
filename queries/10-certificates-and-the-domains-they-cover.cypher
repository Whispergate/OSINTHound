// Certificates observed for collected domains, with the identities the
// certificates cover. Certificate transparency records outlive servers: a
// cert for a subdomain nobody remembers often names infrastructure the
// organization forgot it owns.
OPTIONAL MATCH p = (c:OS_Certificate)-[r:OS_IssuedCertFor]->(d)
WHERE d:OS_Domain OR d:OS_Subdomain
RETURN p
ORDER BY length(p)
LIMIT 250
