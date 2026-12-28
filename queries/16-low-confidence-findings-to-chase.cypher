// The open questions: low-confidence edges that still need a second source
// or a verification pass. Work this list and the high-confidence query grows
// on its own; these are the leads between you and a complete picture.
OPTIONAL MATCH p = (a)-[r]->(b)
WHERE r.confidence = "low"
RETURN p
ORDER BY length(p)
LIMIT 250
