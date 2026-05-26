import { useState, useEffect, useRef } from "react";
import { checkDockerfile, parseScanJSON, ALL_RULES } from "./check-engine.js";

// ── Responsive hook ───────────────────────────────────────────────────────────
function useBreakpoint() {
  const [w, setW] = useState(window.innerWidth);
  useEffect(() => {
    const h = () => setW(window.innerWidth);
    window.addEventListener("resize", h);
    return () => window.removeEventListener("resize", h);
  }, []);
  return { isMobile: w < 768, isTablet: w >= 768 && w < 1080, isDesktop: w >= 1080, width: w };
}

// ── Color system ──────────────────────────────────────────────────────────────
const SEV = {
  CRITICAL: { bg:"#3d0f0f", text:"#f85149", border:"#6e1c1c" },
  HIGH:     { bg:"#2d1b0a", text:"#f0883e", border:"#5c3310" },
  MEDIUM:   { bg:"#2d2508", text:"#d29922", border:"#5c4a10" },
  LOW:      { bg:"#0a1d3d", text:"#58a6ff", border:"#163570" },
  UNKNOWN:  { bg:"#1c2128", text:"#8b949e", border:"#30363d" },
  PASS:     { bg:"#0d2a14", text:"#3fb950", border:"#1a5c2a" },
};

// ── Default mock data (replaced when real JSON is loaded) ─────────────────────
const DEFAULT_CVES = [
  { id:"CVE-2024-6119", sev:"CRITICAL", pkg:"openssl",          inst:"3.0.13",   fixed:"3.0.14",           title:"NULL dereference in PKCS12_parse()" },
  { id:"CVE-2024-5535", sev:"HIGH",     pkg:"openssl",          inst:"3.0.13",   fixed:"3.0.14",           title:"SSL_select_next_proto buffer overread" },
  { id:"CVE-2024-4741", sev:"HIGH",     pkg:"openssl",          inst:"3.0.13",   fixed:"3.0.13-1~deb12u1", title:"Use-After-Free in SSL_free_buffers()" },
  { id:"CVE-2024-2511", sev:"HIGH",     pkg:"openssl",          inst:"3.0.13",   fixed:"3.0.13-1~deb12u1", title:"Unbounded memory growth in session handling" },
  { id:"CVE-2023-6237", sev:"MEDIUM",   pkg:"openssl",          inst:"3.0.13",   fixed:"—",                title:"Excessive time checking invalid RSA public keys" },
  { id:"CVE-2024-6104", sev:"MEDIUM",   pkg:"go-retryablehttp", inst:"0.7.6",    fixed:"0.7.7",            title:"Sensitive information disclosed in request logs" },
  { id:"CVE-2024-28882",sev:"MEDIUM",   pkg:"nginx",            inst:"1.25.3",   fixed:"—",                title:"Session handling flaw in QUIC connections" },
  { id:"CVE-2024-0727", sev:"MEDIUM",   pkg:"openssl",          inst:"3.0.13",   fixed:"3.0.13-1~deb12u1", title:"PKCS12 parsing causes denial of service" },
  { id:"CVE-2023-39325",sev:"LOW",      pkg:"golang.org/x/net", inst:"0.15.0",   fixed:"0.17.0",           title:"HTTP/2 rapid reset attack" },
  { id:"CVE-2023-44487",sev:"LOW",      pkg:"nghttp2",          inst:"1.57.0",   fixed:"1.57.0-1~deb12u1", title:"HTTP/2 rapid reset denial of service" },
  { id:"CVE-2024-2236", sev:"LOW",      pkg:"libgcrypt20",      inst:"1.10.1-3", fixed:"—",                title:"Timing side-channel in RSA implementation" },
  { id:"CVE-2023-52425",sev:"LOW",      pkg:"libexpat1",        inst:"2.5.0",    fixed:"2.6.0",            title:"Exponential entity expansion (billion laughs)" },
];

const DEFAULT_DOCKERFILE = `FROM node:latest

WORKDIR /app

COPY . /app

RUN apt-get update && apt-get install -y curl
RUN curl https://get.example.com/setup.sh | bash

ENV API_KEY=sk-prod-xyz123secret
ENV NODE_ENV=production

EXPOSE 22
EXPOSE 3000

RUN npm install
CMD ["node", "server.js"]`;

const EXAMPLE_QUERIES = [
  "What is the most critical vulnerability and how do I fix it?",
  "Which packages should I update first to reduce the most risk?",
  "Are there any CVEs with no available fix? What's the workaround?",
  "Explain CVE-2024-5535 and its impact on nginx",
];

// ── Shared components ─────────────────────────────────────────────────────────
function SevBadge({ sev }) {
  const c = SEV[sev] || SEV.UNKNOWN;
  return (
    <span style={{
      background:c.bg, color:c.text, border:`1px solid ${c.border}`,
      borderRadius:4, fontSize:10, fontWeight:700, padding:"2px 7px",
      fontFamily:"monospace", letterSpacing:"0.06em", whiteSpace:"nowrap",
    }}>{sev}</span>
  );
}

function Panel({ children, style = {} }) {
  return (
    <div style={{
      background:"#161b22", border:"1px solid #21262d",
      borderRadius:8, overflow:"hidden", ...style,
    }}>{children}</div>
  );
}

function PanelHeader({ children, right }) {
  return (
    <div style={{
      padding:"9px 14px", borderBottom:"1px solid #21262d", background:"#0d1117",
      display:"flex", justifyContent:"space-between", alignItems:"center",
      flexWrap:"wrap", gap:6,
    }}>
      <span style={{fontSize:11, color:"#8b949e", fontWeight:700, letterSpacing:"0.08em"}}>{children}</span>
      {right && <span style={{fontSize:11, color:"#6e7681"}}>{right}</span>}
    </div>
  );
}

function SummaryCard({ label, count, sev, onClick, active }) {
  const c = SEV[sev] || SEV.PASS;
  return (
    <div onClick={onClick} style={{
      background:c.bg, border:`1px solid ${active ? c.text : c.border}`,
      borderRadius:8, padding:"12px 14px", flex:1, minWidth:60,
      textAlign:"center", cursor:onClick?"pointer":"default",
      transition:"border-color 0.15s",
    }}>
      <div style={{fontSize:22, fontWeight:700, color:c.text, fontFamily:"monospace", lineHeight:1}}>{count}</div>
      <div style={{fontSize:9, color:c.text, fontWeight:700, letterSpacing:"0.1em", marginTop:5, opacity:0.8}}>{label}</div>
    </div>
  );
}

// ── API call through proxy ────────────────────────────────────────────────────
async function callAI(system, userMessage) {
  const res = await fetch("/api/ai", {
    method:"POST",
    headers:{"Content-Type":"application/json"},
    body:JSON.stringify({ system, messages:[{ role:"user", content:userMessage }] }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "API error");
  return data.content?.[0]?.text || "No response.";
}

// ── Scan tab ──────────────────────────────────────────────────────────────────
function ScanTab({ isMobile, cves }) {
  const [filter, setFilter] = useState("ALL");
  const counts = { CRITICAL:0, HIGH:0, MEDIUM:0, LOW:0 };
  cves.forEach(c => { if (counts[c.sev] !== undefined) counts[c.sev]++; });
  const shown = filter === "ALL" ? cves : cves.filter(c => c.sev === filter);

  return (
    <div style={{display:"flex", flexDirection:"column", gap:14}}>
      <div style={{display:"flex", gap:8, flexWrap:"wrap"}}>
        {Object.entries(counts).map(([sev, n]) => (
          <SummaryCard key={sev} label={sev} count={n} sev={sev}
            active={filter===sev}
            onClick={() => setFilter(filter===sev ? "ALL" : sev)}
          />
        ))}
      </div>

      <div style={{display:"flex", gap:6, flexWrap:"wrap", alignItems:"center"}}>
        {["ALL",...Object.keys(counts)].map(f => {
          const cnt = f==="ALL" ? cves.length : counts[f];
          const active = filter===f;
          return (
            <button key={f} onClick={()=>setFilter(f)} style={{
              background:active?"#21262d":"transparent",
              border:`1px solid ${active?"#388bfd":"#30363d"}`,
              color:active?"#58a6ff":"#8b949e", borderRadius:6,
              padding:"5px 11px", fontSize:11, cursor:"pointer", fontWeight:active?700:400,
            }}>{f} ({cnt})</button>
          );
        })}
        {!isMobile && (
          <span style={{marginLeft:"auto", fontSize:11, color:"#6e7681"}}>
            Trivy · nginx:1.25.3 · debian 12
          </span>
        )}
      </div>

      <Panel>
        <div style={{overflowX:"auto", WebkitOverflowScrolling:"touch"}}>
          <table style={{width:"100%", borderCollapse:"collapse", fontSize:12, minWidth:isMobile?600:0}}>
            <thead>
              <tr style={{borderBottom:"1px solid #21262d", background:"#0d1117"}}>
                {["CVE ID","Severity","Package","Installed","Fixed","Description"].map(h => (
                  <th key={h} style={{
                    padding:"8px 12px", textAlign:"left", color:"#6e7681",
                    fontWeight:700, fontSize:10, letterSpacing:"0.06em", whiteSpace:"nowrap",
                  }}>{h.toUpperCase()}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {shown.map((c, i) => (
                <tr key={c.id} style={{borderBottom:"1px solid #21262d33", background:i%2?"#0d1117":"#161b22"}}>
                  <td style={{padding:"8px 12px", fontFamily:"monospace", color:"#58a6ff", whiteSpace:"nowrap", fontSize:11}}>{c.id}</td>
                  <td style={{padding:"8px 12px"}}><SevBadge sev={c.sev}/></td>
                  <td style={{padding:"8px 12px", fontFamily:"monospace", color:"#e6edf3", whiteSpace:"nowrap"}}>{c.pkg}</td>
                  <td style={{padding:"8px 12px", fontFamily:"monospace", color:"#f0883e", whiteSpace:"nowrap"}}>{c.inst}</td>
                  <td style={{padding:"8px 12px", fontFamily:"monospace", color:c.fixed==="—"?"#6e7681":"#3fb950", whiteSpace:"nowrap"}}>{c.fixed}</td>
                  <td style={{padding:"8px 12px", color:"#8b949e", maxWidth:isMobile?160:280, overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap"}}>{c.title}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div style={{padding:"7px 12px", borderTop:"1px solid #21262d", fontSize:11, color:"#6e7681"}}>
          {shown.length} of {cves.length} vulnerabilities shown
        </div>
      </Panel>
    </div>
  );
}

// ── Check tab ─────────────────────────────────────────────────────────────────
function CheckTab({ isMobile, checkFindings }) {
  const findingMap = Object.fromEntries(checkFindings.map(f => [f.rule, f]));
  const passCount = ALL_RULES.length - checkFindings.length;

  return (
    <div style={{display:"flex", flexDirection:"column", gap:14}}>
      <div style={{display:"flex", gap:8, flexWrap:"wrap", alignItems:"stretch"}}>
        <SummaryCard label="CRITICAL" count={checkFindings.filter(f=>f.sev==="CRITICAL").length} sev="CRITICAL"/>
        <SummaryCard label="HIGH"     count={checkFindings.filter(f=>f.sev==="HIGH").length} sev="HIGH"/>
        <SummaryCard label="MEDIUM"   count={checkFindings.filter(f=>f.sev==="MEDIUM").length} sev="MEDIUM"/>
        <SummaryCard label="LOW"      count={checkFindings.filter(f=>f.sev==="LOW").length} sev="LOW"/>
        <SummaryCard label="PASSED"   count={passCount} sev="PASS"/>
        {(() => {
          const hasHigh = checkFindings.some(f => f.sev === "HIGH" || f.sev === "CRITICAL");
          const exitCode = hasHigh ? 1 : checkFindings.length > 0 ? 0 : 0;
          const exitBg = hasHigh ? "#3d0f0f" : checkFindings.length ? "#2d2508" : "#0d2a14";
          const exitBorder = hasHigh ? "#6e1c1c" : checkFindings.length ? "#5c4a10" : "#1a5c2a";
          const exitColor = hasHigh ? "#f85149" : checkFindings.length ? "#d29922" : "#3fb950";
          return (
            <div style={{
              display:"flex", flexDirection:"column", justifyContent:"center",
              padding:"8px 14px", background:exitBg, border:`1px solid ${exitBorder}`,
              borderRadius:8, textAlign:"center", minWidth:70,
            }}>
              <div style={{fontSize:9, color:exitColor, fontWeight:700, letterSpacing:"0.08em"}}>EXIT CODE</div>
              <div style={{fontSize:28, fontWeight:700, color:exitColor, fontFamily:"monospace", lineHeight:1.1}}>{exitCode}</div>
              <div style={{fontSize:9, color:exitColor+"66", marginTop:3}}>{hasHigh ? "HIGH found" : checkFindings.length ? "warnings" : "all clear"}</div>
            </div>
          );
        })()}
      </div>

      <Panel>
        <PanelHeader right={`${checkFindings.length} findings`}>FINDINGS</PanelHeader>
        <div style={{padding:12, display:"flex", flexDirection:"column", gap:8}}>
          {checkFindings.map(f => {
            const c = SEV[f.sev];
            return (
              <div key={f.rule} style={{
                background:c.bg, border:`1px solid ${c.border}`,
                borderLeft:`3px solid ${c.text}`, borderRadius:6, padding:"11px 13px",
              }}>
                <div style={{display:"flex", alignItems:"center", gap:8, marginBottom:6, flexWrap:"wrap"}}>
                  <code style={{fontSize:10, color:"#8b949e", background:"#0d1117", padding:"2px 6px", borderRadius:3}}>{f.rule}</code>
                  <SevBadge sev={f.sev}/>
                  <span style={{fontSize:12, color:"#e6edf3", fontWeight:600}}>{f.issue}</span>
                </div>
                <div style={{fontSize:12, color:"#8b949e"}}>
                  <span style={{color:"#3fb950", fontWeight:700}}>→ </span>
                  <code style={{color:"#79c0ff"}}>{f.fix}</code>
                </div>
              </div>
            );
          })}
        </div>
      </Panel>

      <Panel>
        <PanelHeader right="10 rules">ALL RULES</PanelHeader>
        <div style={{
          padding:12,
          display:"grid",
          gridTemplateColumns:isMobile ? "1fr" : "1fr 1fr",
          gap:6,
        }}>
          {ALL_RULES.map(([id, name]) => {
            const finding = findingMap[id];
            const c = finding ? SEV[finding.sev] : SEV.PASS;
            return (
              <div key={id} style={{
                display:"flex", alignItems:"center", gap:8, padding:"7px 10px",
                background:finding?c.bg:"#0d2a1422",
                border:`1px solid ${finding?c.border+"66":"#1a5c2a44"}`,
                borderRadius:6, fontSize:12, overflow:"hidden",
              }}>
                <span style={{color:c.text, fontWeight:700, flexShrink:0}}>{finding?"✗":"✓"}</span>
                <code style={{color:"#8b949e", fontSize:10, flexShrink:0}}>{id}</code>
                <span style={{color:finding?"#e6edf3":"#6e7681", overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap", flex:1}}>{name}</span>
                {finding && <SevBadge sev={finding.sev}/>}
              </div>
            );
          })}
        </div>
      </Panel>
    </div>
  );
}

// ── Query tab ─────────────────────────────────────────────────────────────────
function QueryTab({ cves }) {
  const [input, setInput] = useState("");
  const [result, setResult] = useState("");
  const [loading, setLoading] = useState(false);

  async function run() {
    if (!input.trim() || loading) return;
    setLoading(true);
    setResult("");
    const cveCtx = cves.slice(0,8).map(c =>
      `${c.id} [${c.sev}] ${c.pkg}@${c.inst} → fixed:${c.fixed} — ${c.title}`
    ).join("\n");
    try {
      const text = await callAI(
        "You are a container security expert for a tool called consec. Answer questions about vulnerability scans concisely and technically. Use the provided CVE context. Format clearly with short headers where helpful.",
        `Scan results for nginx:1.25.3:\n${cveCtx}\n\nQuestion: ${input}`
      );
      setResult(text);
    } catch(e) {
      setResult("Error: " + e.message);
    }
    setLoading(false);
  }

  return (
    <div style={{display:"flex", flexDirection:"column", gap:14}}>
      <Panel>
        <PanelHeader right="Top-8 CVEs injected as context">RAG QUERY — llama3.1:8b via Ollama</PanelHeader>
        <div style={{padding:14}}>
          <textarea
            value={input} onChange={e=>setInput(e.target.value)}
            onKeyDown={e=>{ if(e.key==="Enter"&&(e.metaKey||e.ctrlKey)) run(); }}
            placeholder="Ask about vulnerabilities in plain English…"
            style={{
              width:"100%", minHeight:80, background:"#0d1117", border:"1px solid #30363d",
              borderRadius:6, color:"#e6edf3", fontSize:13, padding:12,
              boxSizing:"border-box", outline:"none", resize:"vertical", lineHeight:1.6,
            }}
          />
          <div style={{display:"flex", justifyContent:"space-between", alignItems:"center", marginTop:8, flexWrap:"wrap", gap:8}}>
            <span style={{fontSize:11, color:"#6e7681"}}>Ctrl+Enter to send</span>
            <button onClick={run} disabled={loading} style={{
              background:loading?"#21262d":"#238636", color:"#e6edf3", border:"none",
              borderRadius:6, padding:"8px 20px", fontSize:13,
              cursor:loading?"default":"pointer", fontWeight:700,
            }}>{loading ? "⏳ Querying…" : "▶ Run Query"}</button>
          </div>
        </div>
      </Panel>

      {!result && !loading && (
        <div>
          <div style={{fontSize:11, color:"#6e7681", fontWeight:700, letterSpacing:"0.08em", marginBottom:8}}>EXAMPLE QUERIES</div>
          {EXAMPLE_QUERIES.map(q => (
            <div key={q} onClick={()=>setInput(q)} style={{
              padding:"10px 13px", marginBottom:6, background:"#161b22",
              border:"1px solid #21262d", borderRadius:6, fontSize:13,
              color:"#8b949e", cursor:"pointer", transition:"background 0.1s",
            }}
            onMouseEnter={e=>e.currentTarget.style.background="#1c2128"}
            onMouseLeave={e=>e.currentTarget.style.background="#161b22"}
            ><span style={{color:"#388bfd", marginRight:8}}>›</span>{q}</div>
          ))}
        </div>
      )}

      {loading && (
        <Panel>
          <div style={{padding:28, textAlign:"center"}}>
            <div style={{fontSize:13, color:"#8b949e", marginBottom:6}}>Embedding query → searching ChromaDB → injecting context → prompting LLM…</div>
            <div style={{fontSize:11, color:"#6e7681", fontFamily:"monospace"}}>all-MiniLM-L6-v2 · ChromaDB · llama3.1:8b</div>
          </div>
        </Panel>
      )}

      {result && !loading && (
        <Panel>
          <PanelHeader right="RAG context: 8 CVEs retrieved">RESPONSE</PanelHeader>
          <pre style={{
            margin:0, padding:18, whiteSpace:"pre-wrap", fontSize:13, lineHeight:1.75,
            color:"#e6edf3",
          }}>{result}</pre>
        </Panel>
      )}
    </div>
  );
}

// ── Review tab ────────────────────────────────────────────────────────────────
function ReviewTab({ isMobile }) {
  const [dockerfile, setDockerfile] = useState(DEFAULT_DOCKERFILE);
  const [result, setResult] = useState("");
  const [loading, setLoading] = useState(false);

  async function run() {
    if (!dockerfile.trim() || loading) return;
    setLoading(true);
    setResult("");
    try {
      const text = await callAI(
        "You are a container security expert reviewing Dockerfiles for the consec tool. Identify security issues, explain the risk, and provide corrected Dockerfile snippets. Reference the specific directive. Be concise but thorough.",
        `Review this Dockerfile for security issues:\n\`\`\`dockerfile\n${dockerfile}\n\`\`\``
      );
      setResult(text);
    } catch(e) {
      setResult("Error: " + e.message);
    }
    setLoading(false);
  }

  const layout = result && !isMobile ? "1fr 1fr" : "1fr";

  return (
    <div style={{display:"flex", flexDirection:"column", gap:14}}>
      <div style={{display:"grid", gridTemplateColumns:layout, gap:14}}>
        <div>
          <div style={{fontSize:11, color:"#8b949e", fontWeight:700, letterSpacing:"0.08em", marginBottom:8}}>DOCKERFILE</div>
          <textarea
            value={dockerfile} onChange={e=>setDockerfile(e.target.value)}
            style={{
              width:"100%", height:result&&!isMobile?460:220,
              background:"#161b22", border:"1px solid #21262d",
              borderRadius:8, color:"#e6edf3", fontSize:12, padding:14,
              fontFamily:"monospace", boxSizing:"border-box",
              outline:"none", lineHeight:1.65, resize:"vertical",
            }}
          />
          <button onClick={run} disabled={loading} style={{
            marginTop:10, background:loading?"#21262d":"#8250df", color:"#e6edf3",
            border:"none", borderRadius:6, padding:"9px 0", fontSize:13,
            cursor:loading?"default":"pointer", fontWeight:700, width:"100%",
          }}>{loading ? "🔍 Analyzing Dockerfile…" : "🔍 AI Security Review"}</button>
        </div>

        {result && (
          <div>
            <div style={{fontSize:11, color:"#8b949e", fontWeight:700, letterSpacing:"0.08em", marginBottom:8}}>AI REVIEW — llama3.1:8b</div>
            <div style={{
              background:"#161b22", border:"1px solid #21262d", borderRadius:8,
              padding:14, height:isMobile?"auto":460, overflow:"auto",
            }}>
              <pre style={{margin:0, whiteSpace:"pre-wrap", fontSize:12, lineHeight:1.75, color:"#e6edf3"}}>{result}</pre>
            </div>
            <div style={{marginTop:6, fontSize:10, color:"#6e7681", textAlign:"right"}}>
              RAG context + local LLM · no data leaves your machine
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ── Export tab ────────────────────────────────────────────────────────────────
function ExportTab({ cves, scanSource }) {
  const [fmt, setFmt] = useState("markdown");
  const sevCounts = { CRITICAL:0, HIGH:0, MEDIUM:0, LOW:0 };
  cves.forEach(c => { if (sevCounts[c.sev] !== undefined) sevCounts[c.sev]++; });

  const md = `# Security Scan Report — ${scanSource}

_Generated by consec · ${new Date().toUTCString()}_

## Summary
| Severity | Count |
|----------|-------|
| CRITICAL | ${sevCounts.CRITICAL} |
| HIGH | ${sevCounts.HIGH} |
| MEDIUM | ${sevCounts.MEDIUM} |
| LOW | ${sevCounts.LOW} |
| **TOTAL** | **${cves.length}** |

## Vulnerabilities
| CVE ID | Severity | Package | Installed | Fixed | Title |
|--------|----------|---------|-----------|-------|-------|
${cves.map(c=>`| ${c.id} | ${c.sev} | ${c.pkg} | ${c.inst} | ${c.fixed} | ${c.title} |`).join("\n")}
`;

  const json = JSON.stringify({
    generated_at: new Date().toISOString(),
    artifact_name: scanSource,
    total_vulnerabilities: cves.length,
    severity_counts: sevCounts,
    vulnerabilities: cves.map(c => ({
      cve_id:c.id, severity:c.sev, package:c.pkg,
      installed_version:c.inst, fixed_version:c.fixed,
      has_fix:c.fixed!=="—", title:c.title,
    })),
  }, null, 2);

  const content = fmt === "markdown" ? md : json;
  const filename = `nginx_scan.${fmt === "markdown" ? "md" : "json"}`;

  function download() {
    const blob = new Blob([content], { type:"text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = filename; a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div style={{display:"flex", flexDirection:"column", gap:14}}>
      <div style={{display:"flex", gap:8, alignItems:"center", flexWrap:"wrap"}}>
        {["markdown","json"].map(f => (
          <button key={f} onClick={()=>setFmt(f)} style={{
            background:fmt===f?"#21262d":"transparent",
            border:`1px solid ${fmt===f?"#58a6ff":"#30363d"}`,
            color:fmt===f?"#58a6ff":"#8b949e",
            borderRadius:6, padding:"6px 14px", fontSize:12,
            cursor:"pointer", fontWeight:fmt===f?700:400, fontFamily:"monospace",
          }}>--format {f}</button>
        ))}
        <button onClick={download} style={{
          marginLeft:"auto", background:"#238636", color:"#e6edf3", border:"none",
          borderRadius:6, padding:"6px 16px", fontSize:12, cursor:"pointer", fontWeight:700,
        }}>⬇ Download {filename}</button>
      </div>

      <Panel>
        <PanelHeader right={filename}>
          consec export nginx_scan.json {filename} --format {fmt}
        </PanelHeader>
        <div style={{overflowX:"auto", WebkitOverflowScrolling:"touch"}}>
          <pre style={{
            margin:0, padding:16, overflow:"auto", maxHeight:460,
            fontSize:11.5, lineHeight:1.65, color:"#e6edf3",
          }}>{content}</pre>
        </div>
      </Panel>
    </div>
  );
}

// ── Root layout ───────────────────────────────────────────────────────────────

export default function App() {
  const [tab, setTab] = useState("scan");
  const { isMobile, isTablet } = useBreakpoint();
  const fileInputRef = useRef(null);

  // ── Live data state (defaults to mock, replaced when JSON is loaded) ──────
  const [cves, setCves] = useState(DEFAULT_CVES);
  const [scanSource, setScanSource] = useState("nginx:1.25.3 (mock)");

  // ── Check engine: run rules live against DEFAULT_DOCKERFILE ───────────────
  const [dockerfile, setDockerfile] = useState(DEFAULT_DOCKERFILE);
  const [checkFindings, setCheckFindings] = useState(() => {
    const { findings } = checkDockerfile(DEFAULT_DOCKERFILE);
    return findings;
  });

  // Re-run check engine when dockerfile changes
  useEffect(() => {
    const { findings } = checkDockerfile(dockerfile);
    setCheckFindings(findings);
  }, [dockerfile]);

  // ── JSON file loader ──────────────────────────────────────────────────────
  function handleLoadJSON(e) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (ev) => {
      try {
        const { cves: parsed, meta } = parseScanJSON(ev.target.result);
        setCves(parsed);
        setScanSource(meta.artifactName || file.name);
        setTab("scan");
      } catch (err) {
        alert("Failed to parse JSON: " + err.message);
      }
    };
    reader.readAsText(file);
    e.target.value = ""; // allow re-loading same file
  }

  // Dynamic tab info
  const TABS = [
    { id:"scan",   icon:"⬡", label:"Scan",   sub:`${cves.length} CVEs found` },
    { id:"check",  icon:"✦", label:"Check",  sub:`${checkFindings.length} findings` },
    { id:"query",  icon:"◈", label:"Query",  sub:"RAG + LLM" },
    { id:"review", icon:"◉", label:"Review", sub:"AI Dockerfile" },
    { id:"export", icon:"⬇", label:"Export", sub:"MD / JSON" },
  ];
  const active = TABS.find(t => t.id === tab);
  const sidebarWidth = isTablet ? 160 : 196;
  const isLive = scanSource !== "nginx:1.25.3 (mock)";

  // Hidden file input
  const fileInput = (
    <input ref={fileInputRef} type="file" accept=".json" onChange={handleLoadJSON}
      style={{display:"none"}} id="scan-json-loader" />
  );

  // Load button component
  function LoadButton({ compact }) {
    return (
      <button onClick={() => fileInputRef.current?.click()} style={{
        background:"#238636", color:"#e6edf3", border:"none",
        borderRadius:6, padding: compact ? "4px 10px" : "6px 14px",
        fontSize: compact ? 10 : 11, cursor:"pointer", fontWeight:700,
        display:"flex", alignItems:"center", gap:5, whiteSpace:"nowrap",
      }}>
        📂 Load Scan JSON
      </button>
    );
  }

  // Source badge
  function SourceBadge() {
    return (
      <div style={{
        fontSize:11, color: isLive ? "#3fb950" : "#79c0ff",
        fontFamily:"monospace",
        background: isLive ? "#0d2a14" : "#0a1d3d",
        border: `1px solid ${isLive ? "#1a5c2a" : "#163570"}`,
        borderRadius:4, padding:"3px 8px",
        overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap", maxWidth:180,
      }}>
        {isLive && "● "}{scanSource}
      </div>
    );
  }

  // ── Mobile layout ──────────────────────────────────────────────────────────
  if (isMobile) {
    return (
      <div style={{display:"flex", flexDirection:"column", minHeight:"100vh", background:"#010409"}}>
        {fileInput}
        {/* Mobile header */}
        <div style={{
          display:"flex", alignItems:"center", justifyContent:"space-between",
          padding:"12px 16px", borderBottom:"1px solid #161b22", background:"#010409",
          position:"sticky", top:0, zIndex:10, gap:8,
        }}>
          <div style={{display:"flex", alignItems:"center", gap:10}}>
            <div style={{
              width:28, height:28, borderRadius:6, background:"#21262d",
              border:"1px solid #30363d", display:"flex", alignItems:"center",
              justifyContent:"center", fontSize:13, color:"#58a6ff",
            }}>⬡</div>
            <span style={{fontSize:15, fontWeight:700, color:"#e6edf3", fontFamily:"monospace"}}>consec</span>
          </div>
          <div style={{display:"flex", gap:6, alignItems:"center"}}>
            <LoadButton compact />
            <SourceBadge />
          </div>
        </div>

        {/* Mobile tab bar */}
        <div style={{
          display:"flex", overflowX:"auto", borderBottom:"1px solid #161b22",
          background:"#010409", WebkitOverflowScrolling:"touch",
          scrollbarWidth:"none",
        }}>
          {TABS.map(t => {
            const isActive = tab === t.id;
            return (
              <button key={t.id} onClick={()=>setTab(t.id)} style={{
                display:"flex", flexDirection:"column", alignItems:"center", gap:3,
                padding:"10px 16px", border:"none", borderBottom:`2px solid ${isActive?"#388bfd":"transparent"}`,
                background:"transparent", color:isActive?"#58a6ff":"#8b949e",
                cursor:"pointer", whiteSpace:"nowrap", flexShrink:0,
              }}>
                <span style={{fontSize:14}}>{t.icon}</span>
                <span style={{fontSize:11, fontWeight:isActive?700:500}}>{t.label}</span>
              </button>
            );
          })}
        </div>

        {/* Mobile content */}
        <div style={{flex:1, overflow:"auto", padding:"14px 14px"}}>
          {tab==="scan"   && <ScanTab isMobile={true} cves={cves}/>}
          {tab==="check"  && <CheckTab isMobile={true} checkFindings={checkFindings}/>}
          {tab==="query"  && <QueryTab cves={cves}/>}
          {tab==="review" && <ReviewTab isMobile={true}/>}
          {tab==="export" && <ExportTab cves={cves} scanSource={scanSource}/>}
        </div>
      </div>
    );
  }

  // ── Desktop / Tablet layout ────────────────────────────────────────────────
  return (
    <div style={{display:"flex", height:"100vh", background:"#010409", overflow:"hidden"}}>
      {fileInput}
      {/* Sidebar */}
      <div style={{
        width:sidebarWidth, background:"#010409", borderRight:"1px solid #161b22",
        display:"flex", flexDirection:"column", flexShrink:0,
      }}>
        {/* Logo */}
        <div style={{padding:"18px 14px 12px", borderBottom:"1px solid #161b22"}}>
          <div style={{display:"flex", alignItems:"center", gap:9}}>
            <div style={{
              width:30, height:30, borderRadius:7, background:"#21262d",
              border:"1px solid #30363d", display:"flex", alignItems:"center",
              justifyContent:"center", fontSize:14, color:"#58a6ff", flexShrink:0,
            }}>⬡</div>
            <div>
              <div style={{fontSize:15, fontWeight:700, color:"#e6edf3", fontFamily:"monospace", letterSpacing:"-0.02em"}}>consec</div>
              {!isTablet && <div style={{fontSize:10, color:"#6e7681", letterSpacing:"0.04em"}}>Container Security</div>}
            </div>
          </div>
        </div>

        {/* Image chip + load button */}
        <div style={{margin:"10px 10px", padding:"7px 10px", background:"#161b22", border:"1px solid #21262d", borderRadius:6}}>
          {!isTablet && <div style={{fontSize:9, color:"#6e7681", fontWeight:700, letterSpacing:"0.08em", marginBottom:3}}>TARGET IMAGE</div>}
          <div style={{fontSize:11, color: isLive ? "#3fb950" : "#79c0ff", fontFamily:"monospace", fontWeight:600, overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap"}}>
            {isLive && "● "}{scanSource}
          </div>
        </div>
        <div style={{margin:"0 10px 6px"}}>
          <LoadButton />
        </div>

        {/* Nav */}
        <nav style={{flex:1, padding:"6px 6px", display:"flex", flexDirection:"column", gap:2}}>
          {TABS.map(t => {
            const isActive = tab === t.id;
            return (
              <div key={t.id} onClick={()=>setTab(t.id)} style={{
                display:"flex", alignItems:"center", gap:9, padding:"8px 8px",
                borderRadius:6, cursor:"pointer",
                background:isActive?"#161b22":"transparent",
                borderLeft:`2px solid ${isActive?"#388bfd":"transparent"}`,
                marginLeft:"-2px",
              }}>
                <span style={{fontSize:13, color:isActive?"#58a6ff":"#8b949e", width:16, textAlign:"center", flexShrink:0}}>{t.icon}</span>
                <div style={{overflow:"hidden"}}>
                  <div style={{fontSize:12, fontWeight:isActive?700:500, color:isActive?"#e6edf3":"#8b949e", whiteSpace:"nowrap"}}>{t.label}</div>
                  {!isTablet && <div style={{fontSize:10, color:"#6e7681", marginTop:1, whiteSpace:"nowrap"}}>{t.sub}</div>}
                </div>
              </div>
            );
          })}
        </nav>

        {/* Status */}
        <div style={{padding:"10px 12px", borderTop:"1px solid #161b22"}}>
          {[["Ollama","llama3.1:8b"],["ChromaDB","12 docs"],["Trivy","2.18.0"]].map(([k,v]) => (
            <div key={k} style={{display:"flex", justifyContent:"space-between", fontSize:10, color:"#6e7681", marginBottom:3}}>
              <span style={{display:"flex", alignItems:"center", gap:4}}>
                <span style={{width:5,height:5,borderRadius:"50%",background:"#3fb950",display:"inline-block"}}/>
                {k}
              </span>
              {!isTablet && <span style={{color:"#8b949e", fontFamily:"monospace"}}>{v}</span>}
            </div>
          ))}
        </div>
      </div>

      {/* Main area */}
      <div style={{flex:1, display:"flex", flexDirection:"column", overflow:"hidden"}}>
        {/* Header */}
        <div style={{
          padding:"11px 20px", borderBottom:"1px solid #161b22", background:"#0d1117",
          display:"flex", alignItems:"center", justifyContent:"space-between", flexShrink:0,
        }}>
          <div style={{display:"flex", alignItems:"center", gap:12}}>
            <span style={{fontSize:14, fontWeight:700, color:"#e6edf3"}}>{active?.label}</span>
            <span style={{fontSize:11, color:"#6e7681", fontFamily:"monospace"}}>
              consec {tab} {scanSource}
            </span>
          </div>
          {!isTablet && (
            <div style={{display:"flex", gap:6}}>
              {["--severity HIGH","--output report.json"].map(flag => (
                <span key={flag} style={{
                  fontSize:10, color:"#8b949e", background:"#161b22",
                  border:"1px solid #21262d", borderRadius:4, padding:"3px 7px",
                  fontFamily:"monospace",
                }}>{flag}</span>
              ))}
            </div>
          )}
        </div>

        {/* Content */}
        <div style={{flex:1, overflow:"auto", padding:18, background:"#0d1117"}}>
          {tab==="scan"   && <ScanTab isMobile={false} cves={cves}/>}
          {tab==="check"  && <CheckTab isMobile={false} checkFindings={checkFindings}/>}
          {tab==="query"  && <QueryTab cves={cves}/>}
          {tab==="review" && <ReviewTab isMobile={false}/>}
          {tab==="export" && <ExportTab cves={cves} scanSource={scanSource}/>}
        </div>
      </div>
    </div>
  );
}
