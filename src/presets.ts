export interface Preset {
  label: string;
  mode: 'url' | 'message';
  value: string;
  sender?: string;
  blurb: string;
}

export const PRESETS: Preset[] = [
  {
    label: 'Homoglyph Bank Login',
    mode: 'url',
    // Cyrillic "а" (U+0430) replaces the Latin "a" in "hdfcbank"
    value: 'https://secure.hdfcb\u0430nk.com/netbanking/login?verify=account',
    blurb: 'Cyrillic lookalike of a real bank',
  },
  {
    label: 'Fake UPI Collect Lure',
    mode: 'message',
    value:
      'Congratulations! Your cashback refund of Rs. 4,999 is pending. Approve the UPI collect request and enter your UPI PIN to receive the money immediately. Offer expires today. If it fails install AnyDesk so our agent can help: http://bit.ly/claim-refund',
    blurb: 'PIN-to-receive trick + remote access',
  },
  {
    label: 'Clean GitHub URL',
    mode: 'url',
    value: 'https://github.com/vitejs/vite',
    blurb: 'Legitimate link, should be Safe',
  },
  {
    label: 'Urgent HR Invoice',
    mode: 'message',
    sender: 'hr-payroll@microsoft-payrol1.top',
    value:
      'URGENT: Overdue invoice and updated payroll bank details attached (Invoice_Q4.html). Microsoft HR needs this paid within 2 hours or your salary will be suspended. Do not tell your manager. Verify here: http://microsoft-payrol1.top/login',
    blurb: 'Business-email-compromise pretext',
  },
];
