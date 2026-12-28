// Platform accounts owned by collected personas, over the verified
// OS_HasAccount edges. Unverified enumeration rows never become edges, so
// every path here survived the multi-signal verification pass. Where a
// persona was tied to an AD user, Entra account, or GitHub org already in
// BloodHound, the OS_HasAccount bridge lands on that node instead, and the
// path continues into the corporate graph from here.
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets); the path
// shape is what the Explore canvas draws, shortest first.
OPTIONAL MATCH p = (per:OS_Person)-[:OS_HasAccount]->(acct:OS_Account)
RETURN p
ORDER BY length(p)
LIMIT 100
