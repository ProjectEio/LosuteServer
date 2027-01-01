import assert from 'node:assert/strict'
import { constants, verify } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'

const text = readFileSync(process.argv[2] || 'update.json', 'utf8').trim()
assert(text.length < 16384)
const { payload, signature } = JSON.parse(text)
assert.equal(text, JSON.stringify({ payload, signature }))
const key = readFileSync('release.pem')
assert(verify('sha256', Buffer.from('Losute/update/v1\n' + JSON.stringify(payload)),
  { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, Buffer.from(signature, 'base64')),
  'Signature does not match the pinned Losute APK key')

const { schema, project, version, issuedAt, mirrors, assets } = payload
assert.equal(schema, 1)
assert.equal(project, 'ProjectEio/Losute')
assert(/^(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/.test(version))
assert(Number.isSafeInteger(issuedAt) && issuedAt > 0 && issuedAt <= Date.now() / 1000 + 86400)
if (existsSync('update.json')) {
  const prior = JSON.parse(readFileSync('update.json', 'utf8')).payload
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
console.log('v' + version)
