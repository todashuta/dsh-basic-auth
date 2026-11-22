/**
 * dsh-basic-auth — DSHのWeb GUIのindexルートの前に立つHTTP Basic認証ゲート。
 *
 * DSHは、起動プロセスごとのトークンをURLで渡し、それを署名Cookieに交換して
 * ブラウザを認証する。このプラグインはindexの前にもう1つの固定資格情報を加え、
 * 正しい`Authorization: Basic`ヘッダを同じ署名Cookieに交換する。だからHostに
 * ある他の通信、つまり`/api`ブリッジとすべてのWebSocketは、既存のCookie認証の
 * ままで動き続ける。
 *
 * DSH 0.2.3-alpha.2で`remote-connection`が`/`のexactルートを所有するように
 * なった。そのため、このプラグインはルートを登録せず、`webserver/request`の
 * 前処理でBasic認証を行う。認証に成功したらCookieを設定して`next()`を呼び、
 * `/`の処理は`remote-connection`に任せる。
 *
 * DSH 0.2.2-rc.3で`ctx.connection.authorizeIndex`と`authenticatedUrl`が
 * Token Providerへ移った。このプラグインは
 * `@deepseek-ai/dsh-host-authentication-token`の`src/browser-auth.ts`から
 * BrowserAuthを直接使い、Token Providerと同じ署名鍵とCookie形式を共有する。
 * このモジュールはパッケージの公開APIではないため、DSHの更新で壊れる可能性がある。
 */

import { createHash, timingSafeEqual } from 'node:crypto'

/** Cordisがプラグインを識別する名前。 */
export const name = 'dsh-basic-auth'

/** indexルートを登録する前に必要なサービス。 */
export const inject = ['webServer', 'connection', 'connection.authentication', 'webApp', 'credentials']

/**
 * Token Providerと同じCookie寿命。
 * Cookieの形式と署名鍵を共有するので、値も揃える。
 */
const COOKIE_MAX_AGE_DAYS = 30

const DEFAULT_USERNAME = 'dsh'
const DEFAULT_REALM = 'DeepSeek Harness'
const BASIC_CREDENTIAL = /^Basic[ \t]+([A-Za-z0-9+/=]+)$/iu
const TOKEN_PROBE_URL = 'http://dsh.invalid/'
const TEXT_HEADERS = { 'cache-control': 'no-store', 'content-type': 'text/plain; charset=utf-8' }

/** URL表示済みのroot context。プラグインは同じroot contextでもう一度実効され得る。 */
const ANNOUNCED = new WeakSet()

/**
 * `/`の前処理を`webserver/request`に組み込む。
 * @param ctx - このゲートが必要とするWebサービスを載せたCordis context。
 * @param config - 生のプラグイン設定。{@link resolveSettings}を参照。
 */
export async function apply(ctx, config) {
  const settings = resolveSettings(config ?? {})
  const { BrowserAuth } = await import('@deepseek-ai/dsh-host-authentication-token/src/browser-auth.ts')
  const { Context } = await import('@deepseek-ai/cordis')
  const rootContext = ctx[Context.root]
  const auth = await BrowserAuth.create(rootContext, ctx.credentials, COOKIE_MAX_AGE_DAYS)
  const handle = createRequestHandler(ctx, settings, auth)
  ctx.inject(['webServer'], (webCtx) => {
    webCtx.effect(() => {
      webCtx.on('webserver/request', handle)
      return () => { webCtx.off('webserver/request', handle) }
    }, 'dsh-basic-auth: index gate')
  })
  announce(ctx, settings, auth, rootContext)
}

/**
 * プラグイン設定を正規化して検証する。
 *
 * パスワードが未設定か空のときはBasic認証を無効にし、DSH本来のトークン方式の
 * ままにする。環境変数のタイポが、パスワードを想定した構成を静かに弱めない
 * ためである。
 * @param config - 生のオーバーレイ・設定オブジェクト。
 * @returns 検証済み設定と、Basic認証が有効かどうか。
 */
export function resolveSettings(config) {
  const username = config.username ?? DEFAULT_USERNAME
  const password = config.password ?? process.env.DSH_WEB_PASSWORD ?? ''
  const realm = config.realm ?? DEFAULT_REALM
  if (typeof username !== 'string' || username.length === 0 || username.includes(':')) {
    throw new Error('dsh-basic-auth: username must be a non-empty string without ":"')
  }
  if (typeof password !== 'string') {
    throw new Error('dsh-basic-auth: password must be a string when set')
  }
  if (typeof realm !== 'string' || realm.length === 0 || /["\\\u0000-\u001f\u007f]/u.test(realm)) {
    throw new Error('dsh-basic-auth: realm must be a non-empty string without quotes, backslashes, or control characters')
  }
  return { username, password, realm, enabled: password.length > 0 }
}

/**
 * `/`の前処理を作る。Cookieによる通過、Basic認証、認証後の通過の順に判定する。
 * @param ctx - `connection`を載せたCordis context。
 * @param settings - {@link resolveSettings}が返した検証済み設定。
 * @param auth - Token Providerと同じCookieを発行するBrowserAuth。
 * @returns `/`の`webserver/request`リスナー。
 */
export function createRequestHandler(ctx, settings, auth) {
  return async function handleRequest(request, response, next) {
    if (request.socket?.destroyed || response.destroyed) return
    const url = new URL(request.url ?? '/', 'http://dsh.invalid')
    // `/`以外はこのゲートの対象外
    if (url.pathname !== '/') { await next(); return }

    // Token Providerが`?token=`を先に処理する。ここへ来るのはトークンなしのリクエスト
    const headers = new Headers()
    for (const [name, value] of Object.entries(request.headers)) {
      for (const item of typeof value === 'string' ? [value] : value ?? []) headers.append(name, item)
    }

    const admission = ctx.connection.admit({ headers })
    if ('peer' in admission) { await next(); return }
    // 403はHost/Originのフェンス。Basic認証では直せない
    if (admission.rejection === 403) {
      response.writeHead(403, TEXT_HEADERS)
      response.end('forbidden\n')
      return
    }

    // パスワードが設定されていないとき、このプラグインは素通しにする。
    // indexの401をBasicで置き換えず、DSH本来のトークン方式のままで出す
    if (!settings.enabled) { await next(); return }

    if (!matchesBasicCredential(headers.get('authorization'), settings)) {
      unauthorized(response, settings, request.method === 'HEAD')
      return
    }
    const cookie = mintCookie(ctx, auth, headers)
    if (cookie === undefined) {
      unauthorized(response, settings, request.method === 'HEAD')
      return
    }
    // Cookieを設定して`/`の処理を次へ渡す。`remote-connection`がCookieを検証し、
    // 有効ならindexを返す。303を挟まないので、Cookieの保存が遅い環境でも
    // Basicチャレンジとリダイレクトの間でループしない
    response.setHeader('set-cookie', cookie)
    // 後続のハンドラはリクエストのCookieを見るので、同じリクエストにも組を載せる
    const pair = cookie.split(';', 1)[0]
    request.headers.cookie = request.headers.cookie === undefined
      ? pair
      : `${request.headers.cookie}; ${pair}`
    await next()
  }
}

/**
 * Basic認証の成功時に、Token Providerと同じ署名Cookieを発行する。
 * @param ctx - `webServer`を載せたCordis context。
 * @param auth - Token Providerと同じCookieを発行するBrowserAuth。
 * @param headers - 実リクエストのヘッダ。
 * @returns `Set-Cookie`の値。発行できなければundefined。
 */
function mintCookie(ctx, auth, headers) {
  const tokenUrl = new URL(auth.authenticatedUrl(TOKEN_PROBE_URL))
  const token = tokenUrl.searchParams.get('token')
  if (token === null) return undefined
  const exchange = captureAuthorizeIndex(
    ctx,
    auth,
    { method: 'GET', url: `/?${new URLSearchParams({ token }).toString()}`, headers },
    () => undefined,
  )
  if (exchange === undefined || exchange.status !== 303) return undefined
  const cookie = exchange.headers.get('set-cookie')
  return cookie === null ? undefined : cookie
}

/**
 * Token Providerのindex認証を実行し、そのwriteHead/end応答を
 * FetchのResponseとして受け取る。
 * @param ctx - `webServer`を載せたCordis context。
 * @param auth - Token Providerと同じCookieを発行するBrowserAuth。
 * @param request - indexリクエストのmethod、url、headers。
 * @param onAdmitted - リクエストが通ったときの戻り値。
 * @returns 受け取った応答。通ったときは`onAdmitted()`の結果。
 */
function captureAuthorizeIndex(ctx, auth, request, onAdmitted) {
  let status = 401
  let headers = new Headers()
  let body
  const admitted = auth.authorizeIndex(request, {
    writeHead(nextStatus, nextHeaders) {
      status = nextStatus
      headers = new Headers(nextHeaders)
    },
    end(text) {
      body = text
    },
  }, ctx.webServer.protocol === 'https:')
  if (admitted) return onAdmitted()
  return new Response(body, { status, headers })
}

/**
 * リクエストのBasic資格情報を設定値と比較する。
 * @param headerValue - 生の`Authorization`ヘッダ。存在しないこともある。
 * @param settings - {@link resolveSettings}が返した検証済み設定。
 * @returns ユーザー名とパスワードの両方が一致したときだけtrue。
 */
export function matchesBasicCredential(headerValue, settings) {
  const credential = parseBasicCredential(headerValue)
  if (credential === undefined) return false
  const username = constantTimeMatches(credential.username, settings.username)
  const password = constantTimeMatches(credential.password, settings.password)
  // ビット演算の`&`で両方の比較を必ず評価する。`&&`だとユーザー名が違うときに
  // パスワード比較が短絡し、タイミングオラクルになる
  return (username & password) === 1
}

/**
 * RFC 7617のBasic資格情報を1つデコードする。
 * @param headerValue - 生の`Authorization`ヘッダ。存在しないこともある。
 * @returns ユーザー名とパスワード。Basicでないヘッダにはundefined。
 */
export function parseBasicCredential(headerValue) {
  if (typeof headerValue !== 'string') return undefined
  const match = BASIC_CREDENTIAL.exec(headerValue)
  if (match === null) return undefined
  const decoded = Buffer.from(match[1], 'base64').toString('utf8')
  const separator = decoded.indexOf(':')
  if (separator === -1) return undefined
  return { username: decoded.slice(0, separator), password: decoded.slice(separator + 1) }
}

/**
 * 実行時間で長さや中身を漏らさずに、2つの秘密を比較する。
 * @param actual - クライアントが送った値。
 * @param expected - 設定値。
 * @returns 値が一致したときtrue。
 */
export function constantTimeMatches(actual, expected) {
  const left = createHash('sha256').update(actual, 'utf8').digest()
  const right = createHash('sha256').update(expected, 'utf8').digest()
  return timingSafeEqual(left, right)
}

/**
 * 認証がないリクエストにBasicチャレンジで応じる。
 * @param response - node:httpの応答。
 * @param settings - realmを持つ検証済み設定。
 * @param head - HEADリクエストのときtrueで、応答からbodyを省く。
 */
function unauthorized(response, settings, head) {
  response.writeHead(401, {
    ...TEXT_HEADERS,
    'www-authenticate': `Basic realm="${settings.realm}", charset="UTF-8"`,
  })
  response.end(head ? undefined : 'dsh web authentication required\n')
}

/**
 * Loaderツリーの準備ができたら、トークンなしのURLとBasic認証のユーザー名を
 * 表示する。
 *
 * `web-runtime`は`printUrl`を止めない限りトークン付きURLを表示する。
 * このプラグインが同梱するpatchはそれを止め、オペレーターへ届く表示を1行にする。
 * Loaderを待つのは、`/api`ルートの持ち主と表示の順序で競合しないためで、
 * `web-app`がLoaderを待つのと同じ理由である。
 * @param ctx - `webApp`とLoaderを載せたCordis context。
 * @param settings - どちらのURL形を表示するかを決める検証済み設定。
 * @param auth - トークン付きURLを作るBrowserAuth。
 * @param rootContext - URL表示済みかどうかを覚えるroot context。
 */
function announce(ctx, settings, auth, rootContext) {
  const ready = () => {
    if (ANNOUNCED.has(rootContext)) return
    ANNOUNCED.add(rootContext)
    const url = ctx.webApp.getAdvertisedUrl()
    console.log(`dsh web: ${settings.enabled ? url : auth.authenticatedUrl(url)}`)
    if (settings.enabled) {
      console.log(`dsh web: HTTP Basic authentication is enabled for user ${JSON.stringify(settings.username)}`)
    }
  }
  const loader = ctx.get('loader')
  if (loader === undefined) {
    ready()
    return
  }
  void loader.await().then(() => {
    if (ctx.get('webServer') !== undefined && ctx.get('connection') !== undefined) ready()
  }).catch(() => {
    // 起動は失敗を自前で報告する。死んだサーバーがURLを表示してはいけない
  })
}
