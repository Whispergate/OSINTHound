// Phones and other direct contact intelligence: numbers collected on
// personas or accounts. Carrier and registration checks against these are
// active probes, so they stay behind --active in the CLI and never run from
// the MCP server.
OPTIONAL MATCH p = (n)-[r]->(ph:OS_Phone)
RETURN p
ORDER BY length(p)
LIMIT 100
