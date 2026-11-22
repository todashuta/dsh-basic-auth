import assert from 'node:assert/strict'
import test from 'node:test'
import {
  constantTimeMatches,
  createRequestHandler,
  matchesBasicCredential,
  parseBasicCredential,
  resolveSettings,
} from '../src/index.mjs'

const SETTINGS = { username: 'dsh', password: 's3cret', realm: 'DSH', enabled: true }

function basic(username, password) {
  return `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`
}

function fixture(overrides = {}) {
  const state = { ...overrides }
  const auth = {
    authorizeIndex(request, response, secure) {
      if (state.authorizeIndex !== undefined) return state.authorizeIndex(request, response, secure)
      response.writeHead(401, { 'content-type': 'text/plain; charset=utf-8' })
      response.end('unauthorized\n')
      return false
    },
    authenticatedUrl(base) { return `${base}?token=test-token` },
  }
  const ctx = {
    webServer: { protocol: 'http:' },
    connection: {
      admit(request) {
        return state.admit === undefined ? { rejection: 401 } : state.admit(request)
      },
    },
  }
  return { ctx, state, auth }
}

function request(url = '/', headers = {}) {
  return { method: 'GET', url, headers, socket: { destroyed: false } }
}

function response() {
  return {
    destroyed: false,
    status: undefined,
    headers: {},
    body: undefined,
    writeHead(status, nextHeaders) {
      this.status = status
      Object.assign(this.headers, nextHeaders)
    },
    setHeader(name, value) {
      this.headers[name] = value
    },
    end(body) {
      this.body = body
    },
  }
}

test('resolveSettings defaults to the token-only flow', () => {
  const saved = process.env.DSH_WEB_PASSWORD
  delete process.env.DSH_WEB_PASSWORD
  try {
    assert.deepEqual(resolveSettings({}), {
      username: 'dsh',
      password: '',
      realm: 'DeepSeek Harness',
      enabled: false,
    })
  } finally {
    if (saved === undefined) delete process.env.DSH_WEB_PASSWORD
    else process.env.DSH_WEB_PASSWORD = saved
  }
})

test('resolveSettings reads DSH_WEB_PASSWORD', () => {
  const saved = process.env.DSH_WEB_PASSWORD
  process.env.DSH_WEB_PASSWORD = 'env-secret'
  try {
    const settings = resolveSettings({})
    assert.equal(settings.password, 'env-secret')
    assert.equal(settings.enabled, true)
  } finally {
    if (saved === undefined) delete process.env.DSH_WEB_PASSWORD
    else process.env.DSH_WEB_PASSWORD = saved
  }
})

test('resolveSettings rejects a colon in the user name', () => {
  assert.throws(() => resolveSettings({ username: 'a:b', password: 'x' }), /without ":"/u)
})

test('resolveSettings rejects a quote in the realm', () => {
  assert.throws(() => resolveSettings({ realm: 'a"b', password: 'x' }), /realm/u)
})

test('parseBasicCredential decodes an RFC 7617 credential', () => {
  assert.deepEqual(parseBasicCredential(basic('alice', 's3cret')), { username: 'alice', password: 's3cret' })
  assert.equal(parseBasicCredential('Bearer abc'), undefined)
  assert.equal(parseBasicCredential(undefined), undefined)
  assert.equal(parseBasicCredential(`Basic ${Buffer.from('nocolon').toString('base64')}`), undefined)
})

test('matchesBasicCredential requires both halves', () => {
  assert.equal(matchesBasicCredential(basic('dsh', 's3cret'), SETTINGS), true)
  assert.equal(matchesBasicCredential(basic('dsh', 'wrong'), SETTINGS), false)
  assert.equal(matchesBasicCredential(basic('bob', 's3cret'), SETTINGS), false)
})

test('constantTimeMatches compares two secrets', () => {
  assert.equal(constantTimeMatches('a', 'a'), true)
  assert.equal(constantTimeMatches('a', 'b'), false)
  assert.equal(constantTimeMatches('a', 'a'.repeat(1000)), false)
})

test('an admitted cookie passes to the next handler', async () => {
  const { ctx, auth } = fixture({ admit: () => ({ peer: { id: 'browser' } }) })
  const handle = createRequestHandler(ctx, SETTINGS, auth)
  const res = response()
  let next = false
  await handle(request('/', { host: 'localhost:3080' }), res, async () => { next = true })
  assert.equal(next, true)
  assert.equal(res.status, undefined)
})

test('a valid Basic credential sets the cookie and passes through', async () => {
  const { ctx, auth } = fixture({
    authorizeIndex(request, response, secure) {
      assert.match(request.url, /^\/\?token=test-token$/u)
      assert.equal(secure, false)
      response.writeHead(303, {
        location: './',
        'set-cookie': 'dsh-auth-test=session',
      })
      response.end()
      return false
    },
  })
  const handle = createRequestHandler(ctx, SETTINGS, auth)
  const res = response()
  let next = false
  await handle(request('/', {
    host: 'localhost:3080',
    authorization: basic('dsh', 's3cret'),
  }), res, async () => { next = true })
  assert.equal(next, true)
  assert.equal(res.headers['set-cookie'], 'dsh-auth-test=session')
})

test('a failed token exchange answers 401 without passing through', async () => {
  const { ctx, auth } = fixture({
    authorizeIndex(request, response) {
      response.writeHead(401, { 'content-type': 'text/plain; charset=utf-8' })
      response.end('unauthorized\n')
      return false
    },
  })
  const handle = createRequestHandler(ctx, SETTINGS, auth)
  const res = response()
  let next = false
  await handle(request('/', {
    host: 'localhost:3080',
    authorization: basic('dsh', 's3cret'),
  }), res, async () => { next = true })
  assert.equal(next, false)
  assert.equal(res.status, 401)
})

test('a wrong Basic credential answers 401 with a challenge', async () => {
  const { ctx, auth } = fixture()
  const handle = createRequestHandler(ctx, SETTINGS, auth)
  const res = response()
  let next = false
  await handle(request('/', {
    host: 'localhost:3080',
    authorization: basic('dsh', 'wrong'),
  }), res, async () => { next = true })
  assert.equal(next, false)
  assert.equal(res.status, 401)
  assert.match(res.headers['www-authenticate'], /^Basic realm="DSH", charset="UTF-8"$/u)
  assert.match(res.body, /authentication required/u)
})

test('without a password the handler passes through', async () => {
  const { ctx, auth } = fixture()
  const handle = createRequestHandler(ctx, { ...SETTINGS, password: '', enabled: false }, auth)
  const res = response()
  let next = false
  await handle(request('/'), res, async () => { next = true })
  assert.equal(next, true)
  assert.equal(res.status, undefined)
})

test('the Host/Origin fence answers 403', async () => {
  const { ctx, auth } = fixture({ admit: () => ({ rejection: 403 }) })
  const handle = createRequestHandler(ctx, SETTINGS, auth)
  const res = response()
  let next = false
  await handle(request('/'), res, async () => { next = true })
  assert.equal(next, false)
  assert.equal(res.status, 403)
  assert.equal(res.body, 'forbidden\n')
})

test('a non-root path passes through', async () => {
  const { ctx, auth } = fixture()
  const handle = createRequestHandler(ctx, SETTINGS, auth)
  const res = response()
  let next = false
  await handle(request('/api'), res, async () => { next = true })
  assert.equal(next, true)
  assert.equal(res.status, undefined)
})

test('HEAD responses omit the challenge body', async () => {
  const { ctx, auth } = fixture()
  const handle = createRequestHandler(ctx, SETTINGS, auth)
  const res = response()
  const req = request('/', { host: 'localhost:3080' })
  req.method = 'HEAD'
  await handle(req, res, async () => {})
  assert.equal(res.status, 401)
  assert.equal(res.body, undefined)
})
