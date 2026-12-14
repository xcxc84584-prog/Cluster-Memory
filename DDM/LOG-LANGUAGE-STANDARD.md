# English logging amendment
All canonical system-generated logs and structured error explanations are English, as required by the owner. UI localization is separate and must never mutate persisted records. User data and identifiers are preserved/redacted as appropriate. This commit amends the formal acceptance contract; it does not claim that every existing producer has been audited or migrated.
