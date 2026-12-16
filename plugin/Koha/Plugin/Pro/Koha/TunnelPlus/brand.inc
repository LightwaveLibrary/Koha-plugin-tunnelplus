<style>
.tp{max-width:1100px}
.tp-brand{display:flex;align-items:center;gap:12px;margin:8px 0 20px}
.tp-brand h1{margin:0;font-weight:700;font-size:30px;color:#002f65}
.tp-tunnel{color:#1667c9}.tp-plus{color:#1f9a55}
.tp-version{color:#4a5a70;font-size:13px;margin-left:auto}
.tp-card{background:#fff;border:1px solid #d6dee8;border-radius:12px;padding:20px;margin-bottom:20px}
.tp-card h2{font-size:20px;margin:0 0 12px;color:#002f65}
.tp-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px;margin-bottom:20px}
.tp-stat{background:#fff;border:1px solid #d6dee8;border-radius:12px;padding:16px}
.tp-stat .tp-label{color:#4a5a70;font-size:13px;text-transform:uppercase;letter-spacing:.04em}
.tp-stat .tp-value{font-size:26px;font-weight:700;color:#002f65;margin-top:4px}
.tp-hint{color:#4a5a70;margin:6px 0 0;font-size:13px}
.tp-ok{color:#1f7a45;font-weight:600}.tp-warn{color:#8a6100;font-weight:600}.tp-bad{color:#b42318;font-weight:600}
.tp-dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px;vertical-align:middle}
.tp-dot.ok{background:#1f9a55}.tp-dot.info{background:#1667c9}.tp-dot.warn{background:#d29a00}.tp-dot.fail{background:#b42318}
.tp-checks{list-style:none;padding:0;margin:0}
.tp-checks li{padding:10px 0;border-top:1px solid #eef2f7}
.tp-checks li:first-child{border-top:0}
.tp-checks code{display:block;margin-top:6px;padding:8px 10px;background:#f3f7fc;border-radius:6px;white-space:pre-wrap;color:#142033}
.tp-form .form-group{margin-bottom:14px}
.tp-form label{font-weight:600;color:#002f65;display:block;margin-bottom:4px}
.tp-form input[type=text],.tp-form input[type=number],.tp-form input[type=email],.tp-form select{max-width:420px}
.tp-form .has-error input{border-color:#b42318}
.tp-err{color:#b42318;font-size:13px;margin-top:4px}
.tp-actions{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
</style>
<div class="tp-brand">
  <svg width="44" height="44" viewBox="0 0 120 120" aria-hidden="true"><path d="M10 110 V60 A50 50 0 0 1 110 60 V110" fill="none" stroke="#7d93b2" stroke-width="9" stroke-linecap="round" stroke-dasharray="2 15"/><path d="M27 110 V62 A33 33 0 0 1 93 62 V110" fill="none" stroke="#1d4f8f" stroke-width="10" stroke-linecap="round"/><path d="M43 110 V66 A17 17 0 0 1 77 66 V110" fill="none" stroke="#002f65" stroke-width="10" stroke-linecap="round"/><rect x="56" y="80" width="8" height="26" rx="4" fill="#1f9a55"/><rect x="49" y="89" width="22" height="8" rx="4" fill="#1f9a55"/></svg>
  <h1>Koha <span class="tp-tunnel">Tunnel</span><span class="tp-plus">Plus</span>[% IF page_word %] [% page_word | html %][% END %]</h1>
  <span class="tp-version">v[% version | html %] &middot; instance <code>[% instance | html %]</code></span>
</div>
