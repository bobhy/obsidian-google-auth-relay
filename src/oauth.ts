import { Env } from './types';
import { redirectPage, errorPage } from './html';

const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const HKDF_INFO = 'vaultshare-oauth-v2';

interface AppConfig {
	redirectBase: string;
	displayName: string;
}

const ALLOWED_APPS: Record<string, AppConfig> = {
	vaultshare: {
		redirectBase: 'obsidian://vaultshare-auth',
		displayName: 'Obsidian',
	},
};

interface TokenResponse {
	access_token: string;
	refresh_token?: string;
	expires_in: number;
	token_type: string;
}

interface StatePayload {
	app: string;
	nonce: string;
	pub: string;
}

function htmlResponse(body: string, status = 200): Response {
	return new Response(body, {
		status,
		headers: { 'Content-Type': 'text/html;charset=UTF-8' },
	});
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
	return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export function base64UrlEncode(bytes: Uint8Array): string {
	let bin = '';
	for (let i = 0; i < bytes.length; i++) {
		bin += String.fromCharCode(bytes[i]);
	}
	return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlDecode(raw: string): Uint8Array | null {
	if (!raw || !/^[A-Za-z0-9_-]+=*$/.test(raw)) {
		return null;
	}
	const unpadded = raw.replace(/=+$/g, '');
	if (unpadded.length % 4 === 1) {
		return null;
	}
	const padded = unpadded.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (unpadded.length % 4)) % 4);
	try {
		const bin = atob(padded);
		const out = new Uint8Array(bin.length);
		for (let i = 0; i < bin.length; i++) {
			out[i] = bin.charCodeAt(i);
		}
		return out;
	} catch {
		return null;
	}
}

export function parseState(raw: string): StatePayload | null {
	const bytes = base64UrlDecode(raw);
	if (!bytes) {
		return null;
	}
	try {
		const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes);
		const json: unknown = JSON.parse(text);
		if (!json || typeof json !== 'object') {
			return null;
		}
		const rec = json as Record<string, unknown>;
		if (
			typeof rec.app !== 'string' ||
			typeof rec.nonce !== 'string' ||
			rec.nonce.length === 0 ||
			typeof rec.pub !== 'string'
		) {
			return null;
		}
		const pubBytes = base64UrlDecode(rec.pub);
		if (!pubBytes || pubBytes.length !== 65 || pubBytes[0] !== 0x04) {
			return null;
		}
		return { app: rec.app, nonce: rec.nonce, pub: rec.pub };
	} catch {
		return null;
	}
}

export async function handleCallback(request: Request, env: Env): Promise<Response> {
	const url = new URL(request.url);
	const stateRaw = url.searchParams.get('state');
	const oauthError = url.searchParams.get('error');
	const code = url.searchParams.get('code');

	if (!stateRaw) {
		return htmlResponse(errorPage('Missing authentication parameters.'), 400);
	}

	const state = parseState(stateRaw);
	if (!state) {
		return htmlResponse(errorPage('Invalid state parameter.'), 400);
	}

	const appConfig = ALLOWED_APPS[state.app];
	if (!appConfig) {
		return htmlResponse(errorPage('Unknown app.'), 400);
	}

	if (oauthError) {
		const errParams = new URLSearchParams({
			error: oauthError,
			state: stateRaw,
		});
		const errDesc = url.searchParams.get('error_description');
		if (errDesc) {
			errParams.set('error_description', errDesc);
		}
		return htmlResponse(
			redirectPage(`${appConfig.redirectBase}?${errParams.toString()}`, appConfig.displayName),
		);
	}

	if (!code) {
		return htmlResponse(errorPage('Missing authentication parameters.'), 400);
	}

	const clientPubBytes = base64UrlDecode(state.pub);
	if (!clientPubBytes || clientPubBytes.length !== 65 || clientPubBytes[0] !== 0x04) {
		return htmlResponse(errorPage('Invalid client public key.'), 400);
	}

	let clientPubKey: CryptoKey;
	try {
		clientPubKey = await crypto.subtle.importKey(
			'raw',
			toArrayBuffer(clientPubBytes),
			{ name: 'ECDH', namedCurve: 'P-256' },
			false,
			[],
		);
	} catch {
		return htmlResponse(errorPage('Invalid client public key.'), 400);
	}

	const tokenParams = new URLSearchParams({
		code,
		client_id: env.GOOGLE_CLIENT_ID,
		client_secret: env.GOOGLE_CLIENT_SECRET,
		redirect_uri: env.GOOGLE_REDIRECT_URI,
		grant_type: 'authorization_code',
	});

	const tokenRes = await fetch(GOOGLE_TOKEN_URL, {
		method: 'POST',
		headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
		body: tokenParams.toString(),
	});

	if (!tokenRes.ok) {
		const detail = tokenRes.status >= 500
			? `Google server error (${tokenRes.status})`
			: `Token exchange failed (${tokenRes.status})`;
		return htmlResponse(errorPage(detail), tokenRes.status >= 500 ? 502 : 400);
	}

	const tokens: TokenResponse = await tokenRes.json();
	if (!tokens.refresh_token) {
		const missingParams = new URLSearchParams({
			error: 'missing_refresh_token',
			state: stateRaw,
		});
		return htmlResponse(
			redirectPage(`${appConfig.redirectBase}?${missingParams.toString()}`, appConfig.displayName),
		);
	}

	const serverKeyPair = await crypto.subtle.generateKey(
		{ name: 'ECDH', namedCurve: 'P-256' },
		true,
		['deriveBits'],
	) as CryptoKeyPair;
	const serverPubRaw = await crypto.subtle.exportKey('raw', serverKeyPair.publicKey) as ArrayBuffer;
	const ecdhParams = { name: 'ECDH', public: clientPubKey } as unknown as SubtleCryptoDeriveKeyAlgorithm;
	const sharedBits = await crypto.subtle.deriveBits(
		ecdhParams,
		serverKeyPair.privateKey,
		256,
	);
	const hkdfKey = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
	const aesKey = await crypto.subtle.deriveKey(
		{
			name: 'HKDF',
			hash: 'SHA-256',
			salt: new Uint8Array(0),
			info: toArrayBuffer(new TextEncoder().encode(HKDF_INFO)),
		},
		hkdfKey,
		{ name: 'AES-GCM', length: 256 },
		false,
		['encrypt'],
	);
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const aad = new TextEncoder().encode(stateRaw);
	const plaintext = new TextEncoder().encode(tokens.refresh_token);
	const ct = await crypto.subtle.encrypt(
		{ name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
		aesKey,
		toArrayBuffer(plaintext),
	);

	const callbackParams = new URLSearchParams({
		state: stateRaw,
		srv_pub: base64UrlEncode(new Uint8Array(serverPubRaw)),
		iv: base64UrlEncode(iv),
		ct: base64UrlEncode(new Uint8Array(ct)),
	});

	const callbackUri = `${appConfig.redirectBase}?${callbackParams.toString()}`;
	return htmlResponse(redirectPage(callbackUri, appConfig.displayName));
}

export async function handleTokenRefresh(request: Request, env: Env): Promise<Response> {
	let body: { refresh_token?: string };
	try {
		body = await request.json();
	} catch {
		return Response.json({ error: 'Invalid JSON body' }, { status: 400 });
	}

	if (!body.refresh_token) {
		return Response.json({ error: 'Missing refresh_token' }, { status: 400 });
	}

	const tokenParams = new URLSearchParams({
		refresh_token: body.refresh_token,
		client_id: env.GOOGLE_CLIENT_ID,
		client_secret: env.GOOGLE_CLIENT_SECRET,
		grant_type: 'refresh_token',
	});

	const tokenRes = await fetch(GOOGLE_TOKEN_URL, {
		method: 'POST',
		headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
		body: tokenParams.toString(),
	});

	if (!tokenRes.ok) {
		const errorBody = await tokenRes.text();
		const status = tokenRes.status >= 500 ? 502 : tokenRes.status;
		return new Response(errorBody, {
			status,
			headers: { 'Content-Type': 'application/json' },
		});
	}

	const tokens: TokenResponse = await tokenRes.json();
	const result: Record<string, unknown> = {
		access_token: tokens.access_token,
		expires_in: tokens.expires_in,
	};
	if (tokens.refresh_token) {
		result.refresh_token = tokens.refresh_token;
	}
	return Response.json(result);
}
