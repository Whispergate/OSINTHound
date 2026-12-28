// The organization's contact surface as the public internet sees it: emails
// registered to collected accounts, contact points tied to the org, and any
// phone numbers collection picked up. Corporate contact patterns (first.last,
// f.last) turn one confirmed address into a guess for hundreds more.
OPTIONAL MATCH p = (a)-[r]->(b)
WHERE (a:OS_Account AND b:OS_Email AND type(r) = "OS_RegistersEmail")
   OR (a:OS_Org AND b:OS_Email AND type(r) = "OS_UsesEmailPattern")
   OR (a:OS_Org AND b:OS_Phone)
RETURN p
ORDER BY length(p)
LIMIT 250
