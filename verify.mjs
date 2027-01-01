import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { constants, verify, createPublicKey, createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'

function read(name) {
  const python = process.platform === 'win32' ? 'python' : 'python3'
  return execFileSync(python, ['-c', `
import sys,zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    assert z.namelist() == ["update.json"]
    assert z.infolist()[0].file_size <= 16384
    sys.stdout.buffer.write(z.read("update.json"))
`, name], {maxBuffer:16384,encoding:'utf8'}).trim()
}
const file = process.argv[2] || 'LosuteApplication.zip'
const text = read(file)
assert(text.length < 16384)
const { payload, signature } = JSON.parse(text)
assert.equal(text, JSON.stringify({ payload, signature }))
const key = readFileSync('release.pem')
assert(verify('sha256', Buffer.from('Losute/update/v2\n' + JSON.stringify(payload)),
  { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, Buffer.from(signature, 'base64')),
  'Signature does not match the pinned Losute APK key')

const { schema, project, version, issuedAt, mirrors, servers, assets } = payload
assert.equal(schema, 2)
assert.equal(project, 'ProjectEio/Losute')
assert(/^(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/.test(version))
assert(Number.isSafeInteger(issuedAt) && issuedAt > 0 && issuedAt <= Date.now() / 1000 + 86400)
if (existsSync('LosuteApplication.zip')) {
  const prior = JSON.parse(read('LosuteApplication.zip')).payload
  const number = v => v.split('.').reduce((acc, n) => acc * 1000 + Number(n), 0)
  assert(number(version) >= number(prior.version), 'Refusing a downgrade')
  if (version === prior.version) {
    assert(issuedAt >= prior.issuedAt)
    assert.deepEqual(assets, prior.assets, 'A version cannot change its binaries')
  }
}
assert(Array.isArray(mirrors) && mirrors.length <= 12)
for (const mirror of mirrors) {
  const url = new URL(mirror)
  assert(url.protocol === 'https:' && url.origin === mirror && !url.port)
}

assert(Array.isArray(servers) && servers.length > 0 && servers.length <= 24)
assert.equal(new Set(servers.map(s => s.id)).size, servers.length)
for (const server of servers) {
  assert(/^[a-z0-9][a-z0-9-]{0,23}$/.test(server.id))
  assert.equal(createPublicKey(server.publicKey).asymmetricKeyType, 'ed25519')
  assert(server.endpoints.length > 0 && server.endpoints.length <= 8)
  for (const addr of server.endpoints) {
    const url = new URL(addr)
    assert(['wss:', 'ws:', 'https:', 'http:', 'tcp:', 'udp:'].includes(url.protocol))
    assert(url.hostname && !url.username && !url.password && !url.search && !url.hash)
  }
}

// Only publish metadata for the actual upstream release, never a draft or a stale tag.
const res = await fetch('https://api.github.com/repos/ProjectEio/Losute/releases/latest', {
  headers: process.env.GH_TOKEN ? { Authorization: 'Bearer ' + process.env.GH_TOKEN } : {}
})
assert(res.ok, 'Cannot read upstream release: ' + res.status)
const release = await res.json()
assert.equal(release.tag_name, 'v' + version)
assert(!release.draft && !release.prerelease)
for (const name of ['Losute-Android-arm64.apk', 'Losute-Windows-amd64.zip']) {
  const asset = release.assets.find(file => file.name === name)
  assert(asset && asset.state === 'uploaded')
  assert.equal(asset.size, assets[name].size)
  assert.equal(asset.digest, 'sha256:' + assets[name].sha256)
}
const application = release.assets.find(a => a.name === 'LosuteApplication.zip')
assert.equal(application?.digest, 'sha256:' + createHash('sha256').update(readFileSync(file)).digest('hex'))
console.log('v' + version)
