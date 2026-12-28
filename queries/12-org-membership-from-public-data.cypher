// Who the collected data says works where. OSINTHound only emits OS_WorksAt
// with evidence behind it (a profile field, an org page, a filing), so every
// path here is a public source the analyst can re-check. Employer links are
// the bridge between a personal footprint and a corporate one.
OPTIONAL MATCH p = (p2:OS_Person)-[r:OS_WorksAt]->(o:OS_Org)
RETURN p
ORDER BY length(p)
LIMIT 100
