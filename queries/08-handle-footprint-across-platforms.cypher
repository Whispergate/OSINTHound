// The handle footprint: every platform where the collected username showed
// up, with the username node at the center. A wide footprint is a strong
// same-person signal on its own, and each spoke is a lead worth verifying
// with the account's own content.
OPTIONAL MATCH p = (u:OS_Username)-[r:OS_HasAccount]->(a:OS_Account)
RETURN p
ORDER BY length(p)
LIMIT 250
