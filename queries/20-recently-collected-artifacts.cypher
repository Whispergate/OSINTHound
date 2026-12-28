// What collection touched lately: entities whose edges carry the most recent
// evidence timestamps. Useful right after a new run against a large target,
// and useful again when you come back to a cold case and need to remember
// where you left off.
OPTIONAL MATCH p = (a)-[r]->(b)
WHERE r.evidence IS NOT NULL
RETURN p
ORDER BY r.evidence DESC
LIMIT 100
