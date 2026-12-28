// On-chain exposure: crypto wallets attributed to collected personas through
// public sources. Attribution here is only as good as its evidence, so check
// the edge before you build a narrative on it; a wallet link with weak
// evidence is a hypothesis, not a finding.
OPTIONAL MATCH p = (n)-[r:OS_ControlsWallet]->(w:OS_CryptoWallet)
RETURN p
ORDER BY length(p)
LIMIT 100
