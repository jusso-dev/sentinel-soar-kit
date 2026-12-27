// Per-client self-hosted runner (DESIGN.md 10.7): a small Ubuntu VM in snet-runner, no public IP, egress
// through the NAT gateway or firewall. Maintenance is through Run Command or Azure Bastion on demand, never
// SSH from the internet: the NSG on snet-runner only allows inbound from the VNet, and password auth is off.
//
// Registration token: pass a fresh one from "Settings > Actions > Runners > New self-hosted runner" (valid
// for one hour) only when creating the runner. It's a @secure() param, so it isn't logged in deployment
// history, and cloud-init deletes it after use.
//
// Deploy the runner once: Azure rejects changes to customData on an existing VM, so a later run with a different
// (or empty) token fails. After creation, set deployRunner=false; re-register or upgrade through Run Command.

@minLength(1)
param location string

@minLength(1)
@maxLength(64)
param name string

@minLength(1)
param subnetId string

@description('SSH public key for the admin user. Only reachable from inside the VNet (Bastion or Run Command).')
@minLength(1)
param adminSshPublicKey string

@minLength(1)
@maxLength(64)
param adminUsername string = 'soaradmin'

@secure()
@description('GitHub runner registration token. Optional: empty installs the runner without registering it.')
param registrationToken string = ''

@description('URL of your private deployment repository, which the runner registers to. Never a public one, this kit included: anyone can open a pull request there, and its workflow could run on this VM, inside the client\'s network.')
@minLength(1)
param repoUrl string

@description('Comma-separated labels of the deploy runner. DESIGN.md 10.7: soar-deploy, the client name and the environment. No default labels are added.')
@minLength(1)
param labels string

@description('Comma-separated labels of the second runner on this VM, which only takes kill switch jobs, so the button never waits for a deployment to finish.')
@minLength(1)
param killSwitchLabels string

@description('GitHub Actions runner version and the SHA-256 of its linux-x64 tarball (from the release notes).')
@minLength(1)
param runnerVersion string = '2.338.2'
@minLength(64)
@maxLength(64)
param runnerSha256 string = 'baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40'

param vmSize string = 'Standard_B2s'

param tags object = {}

var cloudInit = reduce([
  { key: '__RUNNER_VERSION__', value: runnerVersion }
  { key: '__RUNNER_SHA256__', value: runnerSha256 }
  { key: '__REPO_URL__', value: repoUrl }
  { key: '__RUNNER_NAME__', value: name }
  { key: '__RUNNER_LABELS__', value: labels }
  { key: '__KILL_SWITCH_LABELS__', value: killSwitchLabels }
  { key: '__REGISTRATION_TOKEN__', value: registrationToken }
], loadTextContent('runner.cloud-init.yaml'), (text, item) => replace(string(text), item.key, item.value))

resource nic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: 'nic-${name}'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          subnet: { id: subnetId }
          privateIPAllocationMethod: 'Dynamic'
        }
      }
    ]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: name
  location: location
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {
    hardwareProfile: { vmSize: vmSize }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: { secureBootEnabled: true, vTpmEnabled: true }
      encryptionAtHost: false
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: 'latest'
      }
      osDisk: {
        name: 'osdisk-${name}'
        createOption: 'FromImage'
        managedDisk: { storageAccountType: 'StandardSSD_LRS' }
        diskSizeGB: 64
        deleteOption: 'Delete'
      }
    }
    osProfile: {
      computerName: name
      adminUsername: adminUsername
      customData: base64(string(cloudInit))
      linuxConfiguration: {
        disablePasswordAuthentication: true
        ssh: {
          publicKeys: [
            {
              path: '/home/${adminUsername}/.ssh/authorized_keys'
              keyData: adminSshPublicKey
            }
          ]
        }
        patchSettings: {
          patchMode: 'AutomaticByPlatform'
          assessmentMode: 'AutomaticByPlatform'
        }
      }
    }
    networkProfile: {
      networkInterfaces: [ { id: nic.id, properties: { deleteOption: 'Delete' } } ]
    }
    diagnosticsProfile: {
      bootDiagnostics: { enabled: true }
    }
  }
}

output id string = vm.id
output name string = vm.name
output privateIp string = nic.properties.ipConfigurations[0].properties.privateIPAddress
