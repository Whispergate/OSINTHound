// One person, everything the workspace found: the persona node with every
// account, employer, location, wallet, and contact attached to it. This is
// the profile view a stakeholder actually wants, and the shape that a
// requires_confirmation merge promotes when identity candidates are approved.
OPTIONAL MATCH p = (person:OS_Person)-[r]-(n)
RETURN p
ORDER BY length(p)
LIMIT 250
