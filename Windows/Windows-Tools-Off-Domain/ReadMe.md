# Windows Tools (Off-Domain)

WIP: this was majorly vibe-coded (ick, I know). However, anything I vibe-code, I plan to fully vet to ensure security and non-malicious code.
Until this tool is marked as vetted, treat this tool as potentially unsafe, and review all code yourself.

## What it Does

Often while working from Entra-joined machines (or non-domain joined machines in general) one might need to access one or more domains with ageing "Windows Tools", but with no modern support to do this.

What's been created here are wrapper launchers that run these tools with "NetOnly" as to allow authentication to external domains.

Some features include:
- Passthrough of account authentication (this only works when the account is hybrid, exists on domain and synced to Entra) and avoids the need to type any password
- External domain credentials entry, but the account entered must be on the domain being authenticated to
- Automatic domain detection (if on an Entra-joined or Hybrid Entra-joined machine), which gets automatically used when no domain is included in username field
- When entering external domain credentials, the username is remembered for subsequent launches for convienence

Features not being considered:
- Storing of external domain account passwords, as that could create security risks
