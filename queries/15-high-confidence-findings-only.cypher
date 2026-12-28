// The findings that would survive scrutiny today: every edge the graph holds
// at high confidence, which means verified entities or multi-source
// corroboration. When the report is due, this query is the part you can
// defend line by line.
OPTIONAL MATCH p = (a)-[r]->(b)
WHERE r.confidence = "high"
RETURN p
ORDER BY length(p)
LIMIT 250
