// The exposure walk: from a breached email address, how far is it to the
// organization through collected identity links? Traversal is undirected on
// purpose, because registration and ownership edges point either way
// (an account registers an email; a person has an account), and an attacker
// walks them in both directions. Every path here is a candidate
// "public data to corporate foothold" story for the report; check the edge
// evidence before telling one.
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets); the path
// shape is what the Explore canvas draws, shortest first.
OPTIONAL MATCH p = (e:OS_Email)-[:OS_BreachedIn|OS_RegistersEmail|OS_HasAccount|OS_WorksAt|OS_UsesEmailPattern*1..6]-(org:OS_Org)
RETURN p
ORDER BY length(p)
LIMIT 100
