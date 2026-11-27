/* Debian Sentinel v0.3.0: integration-bundled badge and report card.
   Loaded automatically via Home Assistant frontend.add_extra_js_url.
   Browser clipboard writes require HTTPS/secure context and user interaction. */
(() => {
  "use strict";
  const STYLE = `
    :host { box-sizing:border-box; display:block; font:inherit; color:var(--primary-text-color,#222); }
    :host(debian-health-badge) { display:inline-flex; }
    * { box-sizing:border-box; }
    button { cursor:pointer; font:inherit; color:inherit; }
    .pill { display:flex; align-items:center; gap:8px; border:1px solid var(--divider-color,#ddd);
      padding:8px 12px; border-radius:100px; background:var(--ha-card-background,var(--card-background-color,#fff));
      white-space:nowrap; min-height:36px; }
    .dot { width:9px; height:9px; flex:0 0 9px; border-radius:100px; background:var(--secondary-text-color); }
    .healthy { background:var(--success-color,#31a354); }
    .warning { background:var(--warning-color,#df9800); }
    .critical, .incomplete { background:var(--error-color,#db4437); }
    .title { font-weight:600; }
    .muted { color:var(--secondary-text-color,#777); font-size:12px; }
    ha-card { display:block; padding:16px; }
    .head { display:flex; justify-content:space-between; align-items:center; gap:12px; }
    .state { display:flex; align-items:center; gap:8px; font-weight:600; }
    .stats { display:flex; flex-wrap:wrap; gap:12px; margin:10px 0; }
    .actions { display:flex; flex-wrap:wrap; gap:8px; margin:12px 0; }
    .actions button { border:1px solid var(--divider-color,#ddd); border-radius:8px;
      background:var(--secondary-background-color,#f5f5f5); padding:9px 12px; }
    .actions button:disabled { opacity:.6; cursor:wait; }
    .feedback { margin:4px 0; min-height:1.2em; font-size:12px; color:var(--secondary-text-color,#777); }
    details { margin-top:10px; border-top:1px solid var(--divider-color,#ddd); padding-top:10px; }
    summary { cursor:pointer; font-weight:600; }
    .report { max-height:55vh; overflow:auto; padding:8px 0; }
    pre { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px;
      white-space:pre-wrap; overflow-wrap:anywhere; }
    textarea { margin-top:10px; width:100%; min-height:120px; padding:8px; border:1px solid var(--divider-color,#ddd);
      border-radius:8px; color:var(--primary-text-color,#222);
      background:var(--card-background-color,#fff); font-size:12px; }
  `;

  const stateFor = (hass, entity) => hass?.states?.[entity];
  const statusClass = (status) => ({ Healthy:"healthy", Warning:"warning", Critical:"critical", Incomplete:"incomplete" })[status] || "incomplete";
  const element = (tag, cls, content) => {
    const out = document.createElement(tag);
    if (cls) out.className = cls;
    if (content !== undefined) out.textContent = String(content);
    return out;
  };

  class DebianHealthBadge extends HTMLElement {
    constructor() { super(); this.attachShadow({mode:"open"}); this._lastSignature = ""; this._running = false; }
    setConfig(config) {
      if (!config.entity) throw new Error("debian-health-badge requires an entity");
      this._cfg = {mode:"status", ...config}; this._render();
    }
    set hass(hass) { this._hass = hass; this._render(); }
    _render() {
      if (!this._cfg || !this._hass) return;
      const obj = stateFor(this._hass, this._cfg.entity);
      const status = obj?.state || "Incomplete";
      const mode = this._cfg.mode;
      const signature = [status,mode,this._running,this._cfg.name].join("|");
      if (signature === this._lastSignature) return;
      this._lastSignature = signature;
      const root=this.shadowRoot;
      root.replaceChildren(element("style", null, STYLE));
      const btn=element("button","pill"); btn.type="button";
      const dot=element("span","dot " + statusClass(status)); btn.append(dot);
      const text=element("span","title",mode === "run" ? (this._running ? "Scanning…" : "Run host audit") : (this._cfg.name || "Debian host") + " · " + status);
      btn.append(text);
      btn.disabled=this._running;
      btn.title=mode === "run" ? "Run a read-only host audit" : "Open host diagnostic report";
      btn.addEventListener("click", () => {
        if (mode === "run") {
          if (!this._cfg.button) { this._toast("Missing button entity in badge config"); return; }
          this._running=true; this._lastSignature=""; this._render();
          Promise.resolve(this._hass.callService("button","press",{entity_id:this._cfg.button}))
            .catch(() => this._toast("Audit request failed; check Home Assistant logs"))
            .finally(() => { this._running=false; this._lastSignature=""; this._render(); });
        } else {
          this.dispatchEvent(new CustomEvent("hass-more-info", {bubbles:true, composed:true, detail:{entityId:this._cfg.entity}}));
        }
      });
      root.append(btn);
    }
    _toast(message) { window.alert(message); }
  }
  customElements.define("debian-health-badge", DebianHealthBadge);

  class DebianHealthCard extends HTMLElement {
    constructor() { super(); this.attachShadow({mode:"open"}); this._signature=""; this._running=false; }
    setConfig(config) {
      if (!config.entity) throw new Error("debian-health-card requires an entity");
      this._cfg=config; this._render();
    }
    set hass(hass) { this._hass=hass; this._render(); }
    getCardSize() { return 5; }
    _render() {
      if (!this._cfg || !this._hass) return;
      const obj=stateFor(this._hass, this._cfg.entity);
      const attrs=obj?.attributes || {};
      const status=obj?.state || "Incomplete";
      const signature=[obj?.last_updated,status,attrs.checked_at,attrs.issue_count,this._running].join("|");
      if (signature === this._signature) return;
      this._signature=signature;
      const oldOpen=Array.from(this.shadowRoot.querySelectorAll("details")).map(e=>e.open);
      const root=this.shadowRoot;
      root.replaceChildren(element("style",null,STYLE));
      const card=element("ha-card");
      const head=element("div","head");
      const title=element("div","state");
      title.append(element("span","dot " + statusClass(status)));
      title.append(element("span",null,(this._cfg.name || "Debian host health") + ": " + status));
      head.append(title); card.append(head);
      const stats=element("div","stats muted");
      const metrics=attrs.metrics || {};
      const facts=[`Critical: ${attrs.critical_count ?? "—"}`,`Warnings: ${attrs.warning_count ?? "—"}`,
        `Unverified: ${attrs.unknown_count ?? "—"}`,`RAM free: ${metrics.ram_available_gib ?? "—"} GiB`,
        `Load (5m): ${metrics.load_5m ?? "—"}`];
      facts.forEach(f=>stats.append(element("span",null,f))); card.append(stats);
      card.append(element("div","muted",`Last checked: ${attrs.checked_at || "never"}`));
      const buttons=element("div","actions");
      const run=element("button",null,this._running ? "Scanning…" : "Run check");
      run.type="button";run.disabled=this._running;
      run.addEventListener("click",()=>this._runCheck());
      const copy=element("button",null,"Copy prompt"); copy.type="button";
      copy.disabled=!attrs.prompt;
      copy.addEventListener("click",()=>this._copyPrompt());
      buttons.append(run,copy);card.append(buttons);
      const feedback=element("div","feedback",this._feedbackText || "");feedback.setAttribute("role","status");feedback.id="feedback";
      card.append(feedback);
      const details=element("details"); details.open=oldOpen.length ? oldOpen[0] : true;
      details.append(element("summary",null,"Health report, recommendations and commands"));
      const reportHolder=element("div","report");
      if (customElements.get("ha-markdown")) {
        const md=element("ha-markdown");
        md.content = attrs.report || "No audit report available.";
        reportHolder.append(md);
      } else {
        reportHolder.append(element("pre",null,attrs.report || "No audit report available."));
      }
      details.append(reportHolder);card.append(details);
      const manual=element("details");manual.open=!!oldOpen[1];
      manual.append(element("summary",null,"Prompt text (manual copy fallback)"));
      const area=element("textarea");area.readOnly=true; area.value=attrs.prompt || "No prompt available.";
      area.setAttribute("aria-label","Diagnostic prompt text");
      manual.append(area);card.append(manual);
      root.append(card);
    }
    async _runCheck() {
      if (!this._cfg.button) {this._feedback("Run button entity not specified in card config");return;}
      this._running=true;this._signature="";this._render();
      try {await this._hass.callService("button","press",{entity_id:this._cfg.button});this._feedback("Audit request completed; report will update.");}
      catch {this._feedback("Failed to request scan; check integration logs.");}
      finally {this._running=false;this._signature="";this._render();}
    }
    async _copyPrompt() {
      const prompt=stateFor(this._hass,this._cfg.entity)?.attributes?.prompt;
      if (!prompt) {this._feedback("No diagnostic prompt available yet.");return;}
      try {
        if (!navigator.clipboard?.writeText) throw new Error("Clipboard API not available");
        await navigator.clipboard.writeText(prompt);
        this._feedback("Diagnostic prompt copied.");
      } catch {
        const manual=this.shadowRoot.querySelectorAll("details")[1];
        manual.open=true;
        const area=manual.querySelector("textarea");area.focus();area.select();
        this._feedback("Clipboard blocked. Prompt selected below; press Ctrl+C (or Copy on mobile).");
      }
    }
    _feedback(text) {this._feedbackText=text; const node=this.shadowRoot.getElementById("feedback"); if(node)node.textContent=text;}
  }
  customElements.define("debian-health-card", DebianHealthCard);

  window.customBadges=window.customBadges || [];
  window.customBadges.push({type:"debian-health-badge",name:"Debian Sentinel badge",description:"Run a scan or show status",preview:false});
  window.customCards=window.customCards || [];
  window.customCards.push({type:"debian-health-card",name:"Debian Sentinel report",description:"Health findings and copyable ChatGPT prompt",preview:false});
})();
