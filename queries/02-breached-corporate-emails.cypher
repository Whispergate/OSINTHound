// Collected email addresses with a confirmed breach, and the breach each one
// appeared in. Breach data is confirm-only: the edge records the breach name
// and date, never credentials, and no login is ever attempted. Every path
// here is a confirmed credential-exposure foothold, and these addresses are
// the seeds of the Tier Zero rule that ships with the schema.
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets); the path
// shape is what the Explore canvas draws, shortest first.
OPTIONAL MATCH p = (e:OS_Email)-[r:OS_BreachedIn]->(b:OS_Breach)
RETURN p
ORDER BY length(p)
LIMIT 100
