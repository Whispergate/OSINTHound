// Every OSINTHound entity in the graph, drawn on the Explore canvas. This is
// the overview of the public-facing collection: identities, infrastructure,
// and exposures in one picture. Returns the nodes themselves (not a count
// table) so the canvas can draw them; click a node for its properties.
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets).
OPTIONAL MATCH (n)
WHERE any(k IN labels(n) WHERE k STARTS WITH "OS_")
RETURN n
ORDER BY n.name
LIMIT 100
