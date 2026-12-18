export interface Env {
  EDUNEXT_STATE: KVNamespace;
  EDUNEXT_USER_ID: string;
  EDUNEXT_PASSWORD: string;
  EDUNEXT_SCHOOL_DOMAIN: string;
  TELEGRAM_BOT_TOKEN: string;
  TELEGRAM_CHAT_ID: string;
  TELEGRAM_EDUNEXT_THREAD_ID: string;
  TRIGGER_SECRET?: string;
}

interface JwtCache {
  token: string;
  exp: number;
}

interface SeenState {
  initialized: boolean;
  circularIds: string[];
  mailIds: string[];
  lastSyncAt: string;
}

interface Attachment {
  filename?: string;
  cloud_front_serving_url?: string;
  servingUrl?: string;
}

interface RawCircular {
  id?: number | string;
  circularid?: number | string;
  circular_id?: number | string;
  name?: string;
  circularname?: string;
  circular_name?: string;
  date?: string;
  discription?: string;
  description?: string;
  summary?: string;
  attachment?: {
    image_array?: Attachment[];
  };
}

interface RawMail {
  id?: string | number;
  mailid?: string | number;
  mail_id?: string | number;
  subject?: string;
  from?: string;
  employeename?: string;
  sender_name?: string;
  date?: string;
  message_html?: string;
  image_array?: Attachment[];
}

const EDUNEXT_BASE = 'https://m1.edubac.com';
const MAX_SEEN_IDS = 200;

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function stripHtml(html: string): string {
  return html
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/p>/gi, '\n')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/[ \t]+/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function truncate(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text;
  return text.slice(0, maxLen - 3).trimEnd() + '...';
}

function parseJwtExp(token: string): number {
  try {
    const parts = token.split('.');
    if (parts.length < 2) return 0;
    const pad = '='.repeat((4 - (parts[1].length % 4)) % 4);
    const b64 = (parts[1] + pad).replace(/-/g, '+').replace(/_/g, '/');
    const payload = JSON.parse(atob(b64));
    return typeof payload?.exp === 'number' ? payload.exp : 0;
  } catch {
    return 0;
  }
}

async function loginEdunext(env: Env): Promise<JwtCache> {
  const domain = env.EDUNEXT_SCHOOL_DOMAIN || 'dpsharni.edunext2.com';
  const res = await fetch(`${EDUNEXT_BASE}/rest/v4/student/openconnect`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'mvcdomainurl': domain,
      'Connection-type': '_write',
    },
    body: JSON.stringify({
      userid: env.EDUNEXT_USER_ID,
      password: env.EDUNEXT_PASSWORD,
    }),
  });

  if (!res.ok) {
    throw new Error(`Edunext login failed (HTTP ${res.status})`);
  }

  const data = (await res.json()) as {
    success?: boolean;
    message?: string;
    data?: { openIdConnect?: string };
  };

  const token = data?.data?.openIdConnect;
  if (!data?.success || !token) {
    throw new Error(`Edunext login rejected: ${data?.message || 'unknown error'}`);
  }

  const cache: JwtCache = { token, exp: parseJwtExp(token) };
  await env.EDUNEXT_STATE.put('edunext_jwt', JSON.stringify(cache));
  return cache;
}

async function getValidToken(env: Env, forceRefresh = false): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  if (!forceRefresh) {
    const cached = await env.EDUNEXT_STATE.get<JwtCache>('edunext_jwt', 'json');
    if (cached?.token && cached.exp - 300 > now) {
      return cached.token;
    }
  }
  const fresh = await loginEdunext(env);
  return fresh.token;
}

async function fetchEdunextJson<T>(env: Env, path: string): Promise<T> {
  const domain = env.EDUNEXT_SCHOOL_DOMAIN || 'dpsharni.edunext2.com';
  let token = await getValidToken(env);

  const doFetch = (jwt: string) =>
    fetch(`${EDUNEXT_BASE}${path}`, {
      method: 'GET',
      headers: {
        'Authorization': `Bearer ${jwt}`,
        'mvcdomainurl': domain,
        'Connection-type': '_read',
        'Content-Type': 'application/json',
      },
    });

  let res = await doFetch(token);
  if (res.status === 401 || res.status === 498) {
    token = await getValidToken(env, true);
    res = await doFetch(token);
  }

  if (!res.ok) {
    throw new Error(`Edunext API ${path} failed (HTTP ${res.status})`);
  }

  let data = (await res.json()) as T & { success?: boolean; message?: string };
  if (data?.success === false) {
    token = await getValidToken(env, true);
    res = await doFetch(token);
    if (!res.ok) {
      throw new Error(`Edunext API ${path} failed after refresh (HTTP ${res.status})`);
    }
    data = (await res.json()) as T & { success?: boolean; message?: string };
  }

  return data;
}

async function tgCall(
  env: Env,
  method: 'sendMessage' | 'sendDocument',
  payload: Record<string, unknown>
): Promise<boolean> {
  const threadId = Number(env.TELEGRAM_EDUNEXT_THREAD_ID);
  const body: Record<string, unknown> = {
    chat_id: env.TELEGRAM_CHAT_ID,
    parse_mode: 'HTML',
    ...payload,
  };
  if (Number.isInteger(threadId) && threadId > 0) {
    body.message_thread_id = threadId;
  }

  const res = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    console.error(`Telegram ${method} failed (${res.status}): ${errText}`);
    return false;
  }

  const data = (await res.json().catch(() => ({}))) as { ok?: boolean };
  return Boolean(data?.ok);
}

async function notifyCircular(env: Env, circ: RawCircular): Promise<boolean> {
  const title = escapeHtml((circ.name || circ.circularname || circ.circular_name || 'Untitled Circular').trim());
  const date = escapeHtml((circ.date || '').trim());
  const rawDesc = stripHtml(circ.discription || circ.description || circ.summary || '');
  const pdfUrl =
    circ.attachment?.image_array?.[0]?.cloud_front_serving_url ||
    circ.attachment?.image_array?.[0]?.servingUrl ||
    '';

  const headerLines = [`<b>Circular: ${title}</b>`];
  if (date) headerLines.push(`Date: ${date}`);
  const header = headerLines.join('\n');

  if (pdfUrl) {
    const descPreview = rawDesc ? `\n\n${escapeHtml(truncate(rawDesc, 600))}` : '';
    const caption = `${header}${descPreview}`;
    if (caption.length <= 1024) {
      const sent = await tgCall(env, 'sendDocument', {
        document: pdfUrl,
        caption,
      });
      if (sent) return true;
    }
  }

  const bodyParts = [header];
  if (rawDesc) bodyParts.push(escapeHtml(truncate(rawDesc, 1500)));
  if (pdfUrl) bodyParts.push(`<a href="${escapeHtml(pdfUrl)}">Open attachment</a>`);

  return tgCall(env, 'sendMessage', {
    text: bodyParts.join('\n\n'),
    link_preview_options: { is_disabled: true },
  });
}

async function notifyMail(env: Env, mail: RawMail): Promise<boolean> {
  const subject = escapeHtml((mail.subject || 'Untitled Message').trim());
  const sender = escapeHtml((mail.employeename || mail.from || mail.sender_name || 'School').trim());
  const date = escapeHtml((mail.date || '').trim());
  const rawBody = stripHtml(mail.message_html || '');

  const lines = [`<b>Mail: ${subject}</b>`, `From: ${sender}`];
  if (date) lines.push(`Date: ${date}`);

  const header = lines.join('\n');
  const attachments = (mail.image_array || [])
    .map((a) => ({
      name: a.filename || 'Attachment',
      url: a.cloud_front_serving_url || a.servingUrl || '',
    }))
    .filter((a) => Boolean(a.url));

  if (attachments.length === 1) {
    const bodyPreview = rawBody ? `\n\n${escapeHtml(truncate(rawBody, 600))}` : '';
    const caption = `${header}${bodyPreview}`;
    if (caption.length <= 1024) {
      const sent = await tgCall(env, 'sendDocument', {
        document: attachments[0].url,
        caption,
      });
      if (sent) return true;
    }
  }

  const parts = [header];
  if (rawBody) {
    parts.push(escapeHtml(truncate(rawBody, 1500)));
  }

  if (attachments.length > 0) {
    const links = attachments.map((a) => `<a href="${escapeHtml(a.url)}">${escapeHtml(a.name)}</a>`);
    parts.push(`Attachments: ${links.join(', ')}`);
  }

  return tgCall(env, 'sendMessage', {
    text: parts.join('\n\n'),
    link_preview_options: { is_disabled: true },
  });
}

function getCircularId(c: RawCircular): string {
  return String(c.id ?? c.circularid ?? c.circular_id ?? '').trim();
}

function getMailId(m: RawMail): string {
  return String(m.id ?? m.mailid ?? m.mail_id ?? '').trim();
}

function mergeSeen(existing: string[], added: string[]): string[] {
  const combined = [...added, ...existing];
  return Array.from(new Set(combined)).slice(0, MAX_SEEN_IDS);
}

async function syncEdunext(env: Env): Promise<{
  seeded: boolean;
  newCirculars: number;
  newMails: number;
  totalCirculars: number;
  totalMails: number;
}> {
  const [circJson, mailJson, storedState] = await Promise.all([
    fetchEdunextJson<{ data?: { circularlist?: RawCircular[]; circular_list?: RawCircular[] } }>(
      env,
      '/rest/v4/student/getcirculardata'
    ),
    fetchEdunextJson<{ data?: { list?: RawMail[]; mail_box_list?: RawMail[] } }>(
      env,
      '/rest/v4/student/Studentinboxnew?limit=1'
    ),
    env.EDUNEXT_STATE.get<SeenState>('seen_state', 'json'),
  ]);

  const circulars = circJson?.data?.circularlist || circJson?.data?.circular_list || [];
  const mails = mailJson?.data?.list || mailJson?.data?.mail_box_list || [];

  const currentCircIds = circulars.map(getCircularId).filter(Boolean);
  const currentMailIds = mails.map(getMailId).filter(Boolean);

  if (!storedState?.initialized) {
    const initialState: SeenState = {
      initialized: true,
      circularIds: currentCircIds.slice(0, MAX_SEEN_IDS),
      mailIds: currentMailIds.slice(0, MAX_SEEN_IDS),
      lastSyncAt: new Date().toISOString(),
    };
    await env.EDUNEXT_STATE.put('seen_state', JSON.stringify(initialState));
    await tgCall(env, 'sendMessage', {
      text: `Edunext notifier active. Tracking ${currentCircIds.length} circulars and ${currentMailIds.length} mailbox messages.`,
    });
    return {
      seeded: true,
      newCirculars: 0,
      newMails: 0,
      totalCirculars: circulars.length,
      totalMails: mails.length,
    };
  }

  const seenCircSet = new Set(storedState.circularIds);
  const seenMailSet = new Set(storedState.mailIds);

  const unseenCirculars = circulars.filter((c) => {
    const id = getCircularId(c);
    return id && !seenCircSet.has(id);
  });

  const unseenMails = mails.filter((m) => {
    const id = getMailId(m);
    return id && !seenMailSet.has(id);
  });

  const sentCircIds: string[] = [];
  for (const circ of unseenCirculars.slice().reverse()) {
    const ok = await notifyCircular(env, circ);
    if (ok) sentCircIds.push(getCircularId(circ));
  }

  const sentMailIds: string[] = [];
  for (const mail of unseenMails.slice().reverse()) {
    const ok = await notifyMail(env, mail);
    if (ok) sentMailIds.push(getMailId(mail));
  }

  if (sentCircIds.length > 0 || sentMailIds.length > 0) {
    const updatedState: SeenState = {
      initialized: true,
      circularIds: mergeSeen(storedState.circularIds, sentCircIds),
      mailIds: mergeSeen(storedState.mailIds, sentMailIds),
      lastSyncAt: new Date().toISOString(),
    };
    await env.EDUNEXT_STATE.put('seen_state', JSON.stringify(updatedState));
  }

  return {
    seeded: false,
    newCirculars: sentCircIds.length,
    newMails: sentMailIds.length,
    totalCirculars: circulars.length,
    totalMails: mails.length,
  };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/ping') {
      return Response.json({ ok: true, service: 'redunxt-tg-notifier' });
    }

    if (url.pathname === '/check' && request.method === 'POST') {
      const auth = request.headers.get('Authorization') || '';
      const expected = env.TRIGGER_SECRET ? `Bearer ${env.TRIGGER_SECRET}` : '';
      if (!expected || auth !== expected) {
        return Response.json({ ok: false, error: 'Unauthorized' }, { status: 401 });
      }
      try {
        const result = await syncEdunext(env);
        return Response.json({ ok: true, ...result });
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        return Response.json({ ok: false, error: message }, { status: 500 });
      }
    }

    return new Response('Not Found', { status: 404 });
  },

  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      syncEdunext(env).catch((err) => {
        console.error('Scheduled Edunext sync failed:', err);
      })
    );
  },
};
