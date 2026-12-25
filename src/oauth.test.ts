import { afterEach, describe, expect, it, vi } from 'vitest';
import { base64UrlDecode, base64UrlEncode, handleCallback, handleTokenRefresh, parseState } from './oauth';
import type { Env } from './types';

const TEST_ENV: Env = {
	GOOGLE_CLIENT_ID: 'test-client-id',
	GOOGLE_CLIENT_SECRET: 'test-client-secret',
	GOOGLE_REDIRECT_URI: 'https://vaultshare-auth.bob-hyman.workers.dev/google/callback',
};

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
	return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

async function makeClientState(app = 'vaultshare', nonce = 'nonce-1234567890') {
	const keyPair = await crypto.subtle.generateKey(
		{ name: 'ECDH', namedCurve: 'P-256' },
		true,
		['deriveBits'],
	) as CryptoKeyPair;
	const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', keyPair.publicKey) as ArrayBuffer);
	const stateObj = { app, nonce, pub: base64UrlEncode(pubRaw) };
	const stateBytes = new TextEncoder().encode(JSON.stringify(stateObj));
	return { keyPair, stateRaw: base64UrlEncode(stateBytes), stateObj };
}

function extractRedirectUri(html: string): URL {
	const match = html.match(/window\.location\.href\s*=\s*("[^"]+")/);
	if (!match) {
		throw new Error('Redirect URI not found in HTML');
	}
	const decoded = JSON.parse(match[1]) as string;
	return new URL(decoded);
}

afterEach(() => {
	vi.restoreAllMocks();
});

describe('parseState', () => {
	it('decodes base64url UTF-8 JSON state with valid P-256 public key', async () => {
		const { stateRaw, stateObj } = await makeClientState('vaultshare', 'nőnce-✓');
		expect(parseState(stateRaw)).toEqual(stateObj);
	});

	it('rejects malformed base64url, missing fields, or invalid pub length/prefix', () => {
		expect(parseState('not!valid!base64')).toBeNull();
		const missingPub = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ app: 'vaultshare', nonce: 'abc' })));
		expect(parseState(missingPub)).toBeNull();

		const badLenPub = base64UrlEncode(
			new TextEncoder().encode(JSON.stringify({ app: 'vaultshare', nonce: 'abc', pub: base64UrlEncode(new Uint8Array(64)) })),
		);
		expect(parseState(badLenPub)).toBeNull();

		const badPrefix = new Uint8Array(65);
		badPrefix[0] = 0x02;
		const badPrefixState = base64UrlEncode(
			new TextEncoder().encode(JSON.stringify({ app: 'vaultshare', nonce: 'abc', pub: base64UrlEncode(badPrefix) })),
		);
		expect(parseState(badPrefixState)).toBeNull();
	});
});

describe('handleCallback', () => {
	it('encrypts refresh_token via ECDH P-256 + HKDF-SHA-256 + AES-GCM and omits plaintext tokens', async () => {
		const { keyPair, stateRaw } = await makeClientState();
		vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
			access_token: 'plaintext-access-token',
			refresh_token: '1//secret-refresh-token',
			expires_in: 3600,
			token_type: 'Bearer',
		}), { status: 200, headers: { 'Content-Type': 'application/json' } })));

		const res = await handleCallback(
			new Request(`https://vaultshare-auth.bob-hyman.workers.dev/google/callback?code=auth-code&state=${encodeURIComponent(stateRaw)}`),
			TEST_ENV,
		);
		expect(res.status).toBe(200);
		const html = await res.text();
		expect(html).not.toContain('plaintext-access-token');
		expect(html).not.toContain('1//secret-refresh-token');

		const redirect = extractRedirectUri(html);
		expect(redirect.protocol).toBe('obsidian:');
		expect(redirect.hostname).toBe('vaultshare-auth');
		expect(redirect.searchParams.get('state')).toBe(stateRaw);
		expect(redirect.searchParams.get('refresh_token')).toBeNull();
		expect(redirect.searchParams.get('access_token')).toBeNull();

		const srvPubBytes = base64UrlDecode(redirect.searchParams.get('srv_pub') ?? '');
		const ivBytes = base64UrlDecode(redirect.searchParams.get('iv') ?? '');
		const ctBytes = base64UrlDecode(redirect.searchParams.get('ct') ?? '');
		expect(srvPubBytes?.length).toBe(65);
		expect(ivBytes?.length).toBe(12);
		expect(ctBytes && ctBytes.length > 16).toBe(true);

		const srvPubKey = await crypto.subtle.importKey(
			'raw',
			toArrayBuffer(srvPubBytes!),
			{ name: 'ECDH', namedCurve: 'P-256' },
			false,
			[],
		);
		const ecdhParams = { name: 'ECDH', public: srvPubKey } as unknown as SubtleCryptoDeriveKeyAlgorithm;
		const sharedBits = await crypto.subtle.deriveBits(ecdhParams, keyPair.privateKey, 256);
		const hkdfKey = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
		const aesKey = await crypto.subtle.deriveKey(
			{
				name: 'HKDF',
				hash: 'SHA-256',
				salt: new Uint8Array(0),
				info: toArrayBuffer(new TextEncoder().encode('vaultshare-oauth-v2')),
			},
			hkdfKey,
			{ name: 'AES-GCM', length: 256 },
			false,
			['decrypt'],
		);
		const decrypted = await crypto.subtle.decrypt(
			{
				name: 'AES-GCM',
				iv: toArrayBuffer(ivBytes!),
				additionalData: toArrayBuffer(new TextEncoder().encode(stateRaw)),
			},
			aesKey,
			toArrayBuffer(ctBytes!),
		);
		expect(new TextDecoder().decode(decrypted)).toBe('1//secret-refresh-token');
	});

	it('forwards error and error_description via URLSearchParams when state and app are valid', async () => {
		const { stateRaw } = await makeClientState();
		const res = await handleCallback(
			new Request(
				`https://vaultshare-auth.bob-hyman.workers.dev/google/callback?error=access_denied&error_description=User+cancelled&state=${encodeURIComponent(stateRaw)}`,
			),
			TEST_ENV,
		);
		expect(res.status).toBe(200);
		const redirect = extractRedirectUri(await res.text());
		expect(redirect.toString()).toContain('obsidian://vaultshare-auth');
		expect(redirect.searchParams.get('error')).toBe('access_denied');
		expect(redirect.searchParams.get('error_description')).toBe('User cancelled');
		expect(redirect.searchParams.get('state')).toBe(stateRaw);
	});

	it('redirects with error=missing_refresh_token when Google omits refresh_token', async () => {
		const { stateRaw } = await makeClientState();
		vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
			access_token: 'acc',
			expires_in: 3600,
			token_type: 'Bearer',
		}), { status: 200, headers: { 'Content-Type': 'application/json' } })));

		const res = await handleCallback(
			new Request(`https://vaultshare-auth.bob-hyman.workers.dev/google/callback?code=c&state=${encodeURIComponent(stateRaw)}`),
			TEST_ENV,
		);
		expect(res.status).toBe(200);
		const redirect = extractRedirectUri(await res.text());
		expect(redirect.searchParams.get('error')).toBe('missing_refresh_token');
		expect(redirect.searchParams.get('state')).toBe(stateRaw);
	});

	it('returns HTTP 400 on invalid client P-256 point without calling Google', async () => {
		const fetchSpy = vi.fn();
		vi.stubGlobal('fetch', fetchSpy);

		// 65-byte 0x04-prefixed point with all zeros (x=0, y=0 is not on P-256 curve)
		const offCurve = new Uint8Array(65);
		offCurve[0] = 0x04;
		const badState = base64UrlEncode(
			new TextEncoder().encode(JSON.stringify({ app: 'vaultshare', nonce: 'abc', pub: base64UrlEncode(offCurve) })),
		);

		const res = await handleCallback(
			new Request(`https://vaultshare-auth.bob-hyman.workers.dev/google/callback?code=c&state=${encodeURIComponent(badState)}`),
			TEST_ENV,
		);
		expect(res.status).toBe(400);
		expect(await res.text()).toContain('Invalid client public key.');
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it('returns HTTP 400 for missing code, invalid state, or unknown/legacy V1 app', async () => {
		const { stateRaw: validState } = await makeClientState('vaultshare');
		const { stateRaw: legacyState } = await makeClientState('vault-share');

		const noCode = await handleCallback(
			new Request(`https://vaultshare-auth.bob-hyman.workers.dev/google/callback?state=${encodeURIComponent(validState)}`),
			TEST_ENV,
		);
		expect(noCode.status).toBe(400);

		const noState = await handleCallback(
			new Request('https://vaultshare-auth.bob-hyman.workers.dev/google/callback?code=abc'),
			TEST_ENV,
		);
		expect(noState.status).toBe(400);

		const unknownApp = await handleCallback(
			new Request(`https://vaultshare-auth.bob-hyman.workers.dev/google/callback?code=abc&state=${encodeURIComponent(legacyState)}`),
			TEST_ENV,
		);
		expect(unknownApp.status).toBe(400);
		expect(await unknownApp.text()).toContain('Unknown app.');
	});

	it('maps Google token exchange failures to 400 or 502', async () => {
		const { stateRaw } = await makeClientState();
		vi.stubGlobal('fetch', vi.fn(async () => new Response('upstream err', { status: 503 })));

		const res502 = await handleCallback(
			new Request(`https://vaultshare-auth.bob-hyman.workers.dev/google/callback?code=c&state=${encodeURIComponent(stateRaw)}`),
			TEST_ENV,
		);
		expect(res502.status).toBe(502);

		vi.stubGlobal('fetch', vi.fn(async () => new Response('bad grant', { status: 400 })));
		const res400 = await handleCallback(
			new Request(`https://vaultshare-auth.bob-hyman.workers.dev/google/callback?code=c&state=${encodeURIComponent(stateRaw)}`),
			TEST_ENV,
		);
		expect(res400.status).toBe(400);
	});
});

describe('handleTokenRefresh', () => {
	it('returns access token and optional rotated refresh token', async () => {
		vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
			access_token: 'new-acc',
			expires_in: 3600,
			refresh_token: 'rotated-rt',
		}), { status: 200 })));

		const res = await handleTokenRefresh(
			new Request('https://vaultshare-auth.bob-hyman.workers.dev/google/token/refresh', {
				method: 'POST',
				body: JSON.stringify({ refresh_token: 'rt-1' }),
			}),
			TEST_ENV,
		);
		expect(res.status).toBe(200);
		expect(await res.json()).toEqual({
			access_token: 'new-acc',
			expires_in: 3600,
			refresh_token: 'rotated-rt',
		});
	});

	it('rejects invalid JSON or missing refresh_token with 400', async () => {
		const badJson = await handleTokenRefresh(
			new Request('https://vaultshare-auth.bob-hyman.workers.dev/google/token/refresh', {
				method: 'POST',
				body: '{bad',
			}),
			TEST_ENV,
		);
		expect(badJson.status).toBe(400);

		const missingRt = await handleTokenRefresh(
			new Request('https://vaultshare-auth.bob-hyman.workers.dev/google/token/refresh', {
				method: 'POST',
				body: JSON.stringify({}),
			}),
			TEST_ENV,
		);
		expect(missingRt.status).toBe(400);
	});
});
