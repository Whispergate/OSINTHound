// Entities that corroborate each other across independent sources, over the
// OS_CrossReference edges produced by leak indexing and graph merges. Each
// edge carries the evidence text for the corroboration, so a short path here
// is a strong identity lead: the same person, org, or asset confirmed twice
// from different directions.
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets); the path
// shape is what the Explore canvas draws, shortest first.
OPTIONAL MATCH p = (a)-[r:OS_CrossReference]-(b)
RETURN p
ORDER BY length(p)
LIMIT 100
