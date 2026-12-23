# cloud-ir-containment-kit

Dry-run-by-default Python CLI for rapid cloud identity containment across **AWS IAM** and **Azure Entra ID**. Designed with zero third-party dependencies and automatic JSON audit logging for incident response chain of custody.

## Capabilities
- **AWS IAM:** Deactivates compromised access keys and attaches an `AWSRevokeOlderSessions` inline deny policy scoped by `aws:TokenIssueTime` to invalidate active temporary sessions.
- **Azure Entra ID:** Generates and runs Microsoft Graph PowerShell containment (`Update-MgUser -AccountEnabled:$false` and `Revoke-MgUserSignInSession`).
- **Safety First:** Runs in `--dry-run` mode by default; requires explicit `--execute` to touch live cloud APIs.

## Quickstart
```bash
# Dry-run AWS IAM containment
python3 contain.py aws --user jdoe --key-id AKIAIOSFODNN7EXAMPLE

# Dry-run Azure Entra ID containment
python3 contain.py azure --upn jdoe@contoso.com

# Execute live (requires active AWS CLI / MgGraph session)
python3 contain.py --execute aws --user jdoe --key-id AKIAIOSFODNN7EXAMPLE


``````
```

end
