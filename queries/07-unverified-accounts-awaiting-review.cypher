// Enumeration candidates that never got a verification pass: accounts with
// verified = false. Single-signal status checks produce these by default, and
// they stay here until the analyst promotes them (osinthound graph promote)
// or rules them out. Acting on an unverified account is acting on a guess,
// so this queue is the review worklist.
OPTIONAL MATCH p = (u:OS_Username)-[r:OS_HasAccount]->(a:OS_Account)
WHERE coalesce(a.verified, false) = false
RETURN p
ORDER BY length(p)
LIMIT 100
