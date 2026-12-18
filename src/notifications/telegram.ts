import { CircularItem, MailboxItem } from '../core/types.js';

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

export class TelegramNotifier {
  private botToken: string | null;
  private chatId: string | null;
  private threadId: number | null;

  constructor(botToken?: string, chatId?: string, threadId?: number | string) {
    this.botToken = botToken || process.env.TELEGRAM_BOT_TOKEN || null;
    this.chatId = chatId || process.env.TELEGRAM_CHAT_ID || null;
    const rawThread = threadId ?? process.env.TELEGRAM_EDUNEXT_THREAD_ID;
    const parsed = rawThread ? Number(rawThread) : NaN;
    this.threadId = Number.isInteger(parsed) && parsed > 0 ? parsed : null;
  }

  public isEnabled(): boolean {
    return Boolean(this.botToken && this.chatId);
  }

  private async callApi(method: 'sendMessage' | 'sendDocument', payload: Record<string, unknown>): Promise<boolean> {
    if (!this.isEnabled()) return false;

    const url = `https://api.telegram.org/bot${this.botToken}/${method}`;
    const body: Record<string, unknown> = {
      chat_id: this.chatId,
      parse_mode: 'HTML',
      ...payload,
    };
    if (this.threadId) {
      body.message_thread_id = this.threadId;
    }

    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      return res.ok;
    } catch (err) {
      console.error(`Telegram ${method} error:`, err);
      return false;
    }
  }

  public async sendMessage(text: string): Promise<boolean> {
    return this.callApi('sendMessage', {
      text,
      link_preview_options: { is_disabled: true },
    });
  }

  public async sendDocument(fileUrl: string, caption?: string): Promise<boolean> {
    return this.callApi('sendDocument', {
      document: fileUrl,
      caption: caption || '',
    });
  }

  public async notifyCircular(circular: CircularItem): Promise<boolean> {
    if (!this.isEnabled()) return false;

    const title = escapeHtml((circular.name || 'Untitled Circular').trim());
    const date = escapeHtml((circular.date || '').trim());
    const cleanDesc = stripHtml(circular.discription || '');
    const pdfUrl =
      circular.attachment?.image_array?.[0]?.cloud_front_serving_url ||
      circular.attachment?.image_array?.[0]?.servingUrl ||
      '';

    const header = `<b>Circular: ${title}</b>` + (date ? `\nDate: ${date}` : '');

    if (pdfUrl) {
      const descPreview = cleanDesc ? `\n\n${escapeHtml(cleanDesc.slice(0, 600))}${cleanDesc.length > 600 ? '...' : ''}` : '';
      const caption = `${header}${descPreview}`;
      if (caption.length <= 1024) {
        const docSuccess = await this.sendDocument(pdfUrl, caption);
        if (docSuccess) return true;
      }
    }

    const parts = [header];
    if (cleanDesc) {
      parts.push(escapeHtml(cleanDesc.slice(0, 1500) + (cleanDesc.length > 1500 ? '...' : '')));
    }
    if (pdfUrl) {
      parts.push(`<a href="${escapeHtml(pdfUrl)}">Open attachment</a>`);
    }

    return this.sendMessage(parts.join('\n\n'));
  }

  public async notifyMail(mail: MailboxItem): Promise<boolean> {
    if (!this.isEnabled()) return false;

    const subject = escapeHtml((mail.subject || 'Untitled Message').trim());
    const sender = escapeHtml((mail.employeename || mail.from || 'School').trim());
    const date = escapeHtml((mail.date || '').trim());
    const cleanBody = stripHtml(mail.message_html || '');

    const header = `<b>Mail: ${subject}</b>\nFrom: ${sender}` + (date ? `\nDate: ${date}` : '');
    const parts = [header];
    if (cleanBody) {
      parts.push(escapeHtml(cleanBody.slice(0, 1500) + (cleanBody.length > 1500 ? '...' : '')));
    }

    return this.sendMessage(parts.join('\n\n'));
  }
}
