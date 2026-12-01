import { useMemo, useState } from 'react';
import Gauge, { SEVERITY_COLOR } from './components/Gauge';
import { analyzeMessage, analyzeUrl, reportToJSON, reportToText, type Report } from './engine/scanner';
import { PRESETS, type Preset } from './presets';

type Mode = 'url' | 'message';

function download(name: string, text: string, type: string) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  a.click();
  URL.revokeObjectURL(a.href);
}

export default function App() {
  const [mode, setMode] = useState<Mode>('url');
  const [url, setUrl] = useState('');
  const [body, setBody] = useState('');
  const [sender, setSender] = useState('');
  const [report, setReport] = useState<Report | null>(null);
  const [toast, setToast] = useState('');

  const run = (m: Mode, u = url, b = body, s = sender) => {
    if (m === 'url') setReport(u.trim() ? analyzeUrl(u) : null);
    else setReport(b.trim() ? analyzeMessage({ body: b, sender: s }) : null);
  };

  const applyPreset = (p: Preset) => {
    setMode(p.mode);
    if (p.mode === 'url') setUrl(p.value);
    else { setBody(p.value); setSender(p.sender ?? ''); }
    run(p.mode, p.value, p.value, p.sender ?? '');
  };

  const flash = (t: string) => { setToast(t); setTimeout(() => setToast(''), 1800); };
  const copy = async (text: string) => {
    try { await navigator.clipboard.writeText(text); flash('Copied to clipboard'); }
    catch { flash('Copy failed — use download'); }
  };

  const color = report ? SEVERITY_COLOR[report.severity] : '#374151';
  const switchMode = (m: Mode) => { setMode(m); setReport(null); };
  const canScan = useMemo(() => (mode === 'url' ? url.trim() : body.trim()).length > 0, [mode, url, body]);

  return (
    <div className="app">
      <header>
        <h1>🛡️ PhishVault</h1>
        <p>Offline-first URL, email &amp; payment-scam forensics. Everything runs in your browser; nothing is uploaded.</p>
      </header>

      <section className="presets" aria-label="Test presets">
        <span>Try a preset:</span>
        {PRESETS.map((p) => (
          <button key={p.label} className="chip" onClick={() => applyPreset(p)} title={p.blurb}>{p.label}</button>
        ))}
      </section>

      <div className="tabs" role="tablist">
        <button role="tab" aria-selected={mode === 'url'} className={mode === 'url' ? 'active' : ''} onClick={() => switchMode('url')}>🔗 URL Scanner</button>
        <button role="tab" aria-selected={mode === 'message'} className={mode === 'message' ? 'active' : ''} onClick={() => switchMode('message')}>✉️ Message / Scam Analyzer</button>
      </div>

      <main className="grid">
        <section className="card">
          {mode === 'url' ? (
            <>
              <label htmlFor="url">Suspicious link</label>
              <input id="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com/login"
                onKeyDown={(e) => e.key === 'Enter' && run('url')} spellCheck={false} />
            </>
          ) : (
            <>
              <label htmlFor="sender">Sender address (optional)</label>
              <input id="sender" value={sender} onChange={(e) => setSender(e.target.value)} placeholder="support@example.com" spellCheck={false} />
              <label htmlFor="body">Message, email or UPI request text</label>
              <textarea id="body" rows={9} value={body} onChange={(e) => setBody(e.target.value)} placeholder="Paste the suspicious message here…" />
            </>
          )}
          <button className="primary" disabled={!canScan} onClick={() => run(mode)}>Analyze</button>
        </section>

        <section className="card result" aria-live="polite">
          {!report ? (
            <p className="muted">Run an analysis or pick a preset to see the risk gauge, evidence and safe-action checklist.</p>
          ) : (
            <>
              <Gauge score={report.score} severity={report.severity} />
              <h2 style={{ color }}>{report.severity}</h2>

              <h3>Evidence ({report.flags.length})</h3>
              {report.flags.length === 0 ? <p className="muted">No suspicious indicators detected.</p> : (
                <ul className="flags">
                  {report.flags.map((f, i) => (
                    <li key={f.id + i} className={f.level}>
                      <strong>{f.title}</strong> <span className="w">+{f.weight}</span>
                      <div>{f.detail}</div>
                    </li>
                  ))}
                </ul>
              )}

              <h3>Safe-action checklist</h3>
              <ol className="checklist">{report.checklist.map((c, i) => <li key={i}>{c}</li>)}</ol>

              <div className="actions">
                <button onClick={() => copy(reportToText(report))}>Copy text report</button>
                <button onClick={() => copy(reportToJSON(report))}>Copy JSON</button>
                <button onClick={() => download('phishvault-report.json', reportToJSON(report), 'application/json')}>Download JSON</button>
                <button onClick={() => download('phishvault-report.txt', reportToText(report), 'text/plain')}>Download TXT</button>
              </div>
            </>
          )}
        </section>
      </main>

      <footer>PhishVault · MIT · SafeSpace Hacks · Heuristic tool: a Safe result is not a guarantee.</footer>
      {toast && <div className="toast" role="status">{toast}</div>}
    </div>
  );
}
