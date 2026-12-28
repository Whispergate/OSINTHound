// Leaked files and datasets that name collected entities through the
// OS_CrossReference edges the leak indexer emits. Each hit says: this dump
// was checked because the workspace already contained an entity from it, so
// read the surrounding records before treating the connection as new.
OPTIONAL MATCH p = (f:OS_LeakedFile)-[r:OS_CrossReference]->(n)
RETURN p
ORDER BY length(p)
LIMIT 250
