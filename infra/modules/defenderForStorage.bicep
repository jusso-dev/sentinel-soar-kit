// Defender for Storage per account (DESIGN.md 10.8). Resource-level, so it needs no subscription rights and
// doesn't touch the client's other storage. Malware scanning and sensitive data discovery are off: the SOAR
// accounts hold host state, not uploads. To verify current per-account pricing.

@minLength(1)
param storageAccountNames string[]

resource accounts 'Microsoft.Storage/storageAccounts@2024-01-01' existing = [for name in storageAccountNames: {
  name: name
}]

resource defender 'Microsoft.Security/defenderForStorageSettings@2022-12-01-preview' = [for (name, i) in storageAccountNames: {
  name: 'current'
  scope: accounts[i]
  properties: {
    isEnabled: true
    overrideSubscriptionLevelSettings: true
    malwareScanning: {
      onUpload: { isEnabled: false }
    }
    sensitiveDataDiscovery: { isEnabled: false }
  }
}]
