// Physical-world leads: collected personas and accounts tied to locations.
// These edges are among the most sensitive in the graph, so collection only
// emits them from public sources with a date on the evidence, and reports
// built with --redact strip the names off them.
OPTIONAL MATCH p = (n)-[r:OS_LocatedAt]->(l:OS_Location)
RETURN p
ORDER BY length(p)
LIMIT 100
