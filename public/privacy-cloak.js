(function () {
  'use strict';

  // Show a local math-learning cover whenever this page loses focus or is hidden.
  // The original TSW interface stays mounted underneath and is restored on return.
  if (window.__TSWPrivacyCloakInstalled) return;
  window.__TSWPrivacyCloakInstalled = true;

  var style = document.createElement('style');
  style.textContent = [
    '#np-privacy-cover{position:fixed;inset:0;z-index:2147483647;display:none;overflow:auto;background:#f5f7fb;color:#182235;font:14px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif; isolation:isolate;}',
    '#np-privacy-cover.np-visible{display:block;}',
    '#np-privacy-cover *{box-sizing:border-box;}',
    '#np-privacy-cover .np-shell{min-height:100%;}',
    '#np-privacy-cover .np-top{height:66px;background:#fff;border-bottom:1px solid #e7ebf2;display:flex;align-items:center;justify-content:space-between;padding:0 clamp(18px,5vw,64px);}',
    '#np-privacy-cover .np-brand{display:flex;align-items:center;gap:11px;font-size:19px;font-weight:750;letter-spacing:-.6px;color:#182235;}',
    '#np-privacy-cover .np-mark{width:32px;height:32px;border-radius:10px;background:#315fce;color:white;display:grid;place-items:center;font-weight:800;font-size:17px;}',
    '#np-privacy-cover .np-topright{display:flex;align-items:center;gap:18px;color:#68748a;font-size:13px;}',
    '#np-privacy-cover .np-avatar{width:34px;height:34px;border-radius:50%;background:#e5ecff;color:#315fce;display:grid;place-items:center;font-weight:700;}',
    '#np-privacy-cover .np-layout{width:min(1120px,92vw);margin:38px auto 64px;display:grid;grid-template-columns: minmax(0,1.7fr) minmax(240px,.8fr);gap:22px;}',
    '#np-privacy-cover .np-welcome{grid-column:1/-1;margin-bottom:3px;}',
    '#np-privacy-cover .np-eyebrow{color:#5271b8;font-size:11px;font-weight:750;letter-spacing:1.3px;text-transform:uppercase;}',
    '#np-privacy-cover h1{font-size:clamp(25px,4vw,34px);line-height:1.2;letter-spacing:-1.1px;margin:7px 0;color:#182235;}',
    '#np-privacy-cover .np-muted{color:#758197;}',
    '#np-privacy-cover .np-card{background:#fff;border:1px solid #e7ebf2;border-radius:15px;padding:22px;box-shadow:0 3px 14px rgba(31,49,83,.035);}',
    '#np-privacy-cover .np-card h2{font-size:16px;letter-spacing:-.25px;margin:0 0 5px;color:#202d43;}',
    '#np-privacy-cover .np-cardhead{display:flex;align-items:center;justify-content:space-between;margin-bottom:18px;}',
    '#np-privacy-cover .np-link{color:#315fce;font-size:12px;font-weight:650;}',
    '#np-privacy-cover .np-course{display:flex;align-items:center;gap:14px;padding:14px 0;border-top:1px solid #eef1f6;}',
    '#np-privacy-cover .np-course:first-of-type{border-top:0;}',
    '#np-privacy-cover .np-courseicon{width:43px;height:43px;border-radius:12px;display:grid;place-items:center;font-size:19px;font-weight:750;flex:none;}',
    '#np-privacy-cover .np-blue{background:#eaf0ff;color:#315fce;} #np-privacy-cover .np-green{background:#e7f6ef;color:#27845a;} #np-privacy-cover .np-orange{background:#fff1df;color:#bd7625;}',
    '#np-privacy-cover .np-courseinfo{flex:1;min-width:0;}',
    '#np-privacy-cover .np-courseinfo strong{display:block;font-size:13px;color:#26334a;}',
    '#np-privacy-cover .np-courseinfo small{color:#8490a3;font-size:11px;}',
    '#np-privacy-cover .np-progress{height:6px;border-radius:10px;background:#edf0f5;margin-top:8px;overflow:hidden;}',
    '#np-privacy-cover .np-progress span{display:block;height:100%;border-radius:10px;background:#5579d5;}',
    '#np-privacy-cover .np-statrow{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:14px;}',
    '#np-privacy-cover .np-stat{background:#f7f8fc;border-radius:11px;padding:13px;}',
    '#np-privacy-cover .np-stat strong{display:block;font-size:22px;letter-spacing:-.7px;color:#26334a;}',
    '#np-privacy-cover .np-stat small{color:#8490a3;font-size:11px;}',
    '#np-privacy-cover .np-lesson{display:flex;gap:11px;align-items:center;padding:12px 0;border-top:1px solid #eef1f6;}',
    '#np-privacy-cover .np-lesson:first-of-type{border-top:0;}',
    '#np-privacy-cover .np-check{width:23px;height:23px;border-radius:7px;background:#e9f5ef;color:#28835b;display:grid;place-items:center;font-weight:800;}',
    '#np-privacy-cover .np-lesson strong{font-size:12px;display:block;color:#2a374d;}',
    '#np-privacy-cover .np-lesson small{font-size:11px;color:#8792a5;}',
    '#np-privacy-cover .np-bottom{grid-column:1/-1;text-align:center;color:#9aa3b2;font-size:11px;padding-top:12px;}',
    '@media(max-width:720px){#np-privacy-cover .np-layout{grid-template-columns:1fr;margin-top:24px;}#np-privacy-cover .np-welcome{grid-column:auto;}#np-privacy-cover .np-bottom{grid-column:auto;}#np-privacy-cover .np-topright .np-greeting{display:none;}}',
    '@media(max-width:420px){#np-privacy-cover .np-layout{width:94vw;gap:14px;}#np-privacy-cover .np-card{padding:17px;}#np-privacy-cover .np-statrow{gap:6px;}#np-privacy-cover .np-stat{padding:10px;}#np-privacy-cover .np-stat strong{font-size:19px;}}'
  ].join('\n');
  document.head.appendChild(style);

  var cover = document.createElement('div');
  cover.id = 'np-privacy-cover';
  cover.setAttribute('aria-hidden', 'true');
  cover.innerHTML = [
    '<div class="np-shell">',
      '<header class="np-top">',
        '<div class="np-brand"><span class="np-mark">N</span><span>NumberPath</span></div>',
        '<div class="np-topright"><span class="np-greeting">Learning dashboard</span><span class="np-avatar">S</span></div>',
      '</header>',
      '<main class="np-layout">',
        '<section class="np-welcome"><div class="np-eyebrow">Student dashboard</div><h1>Good to see you again.</h1><p class="np-muted">Pick up where you left off and keep making progress.</p></section>',
        '<section class="np-card">',
          '<div class="np-cardhead"><div><h2>Your learning</h2><p class="np-muted">Recent courses and practice</p></div><span class="np-link">View all</span></div>',
          '<div class="np-course"><div class="np-courseicon np-blue">x²</div><div class="np-courseinfo"><strong>Algebra foundations</strong><small>Unit 4 · Linear equations</small><div class="np-progress"><span style="width:72%"></span></div></div></div>',
          '<div class="np-course"><div class="np-courseicon np-green">△</div><div class="np-courseinfo"><strong>Geometry essentials</strong><small>Unit 2 · Angles and shapes</small><div class="np-progress"><span style="width:46%"></span></div></div></div>',
          '<div class="np-course"><div class="np-courseicon np-orange">⅞</div><div class="np-courseinfo"><strong>Number sense</strong><small>Unit 6 · Fractions and decimals</small><div class="np-progress"><span style="width:88%"></span></div></div></div>',
        '</section>',
        '<aside class="np-card">',
          '<div class="np-cardhead"><div><h2>This week</h2><p class="np-muted">Your learning activity</p></div></div>',
          '<div class="np-statrow"><div class="np-stat"><strong>4</strong><small>Study days</small></div><div class="np-stat"><strong>12</strong><small>Lessons</small></div><div class="np-stat"><strong>86%</strong><small>Accuracy</small></div></div>',
          '<div style="height:18px"></div><div class="np-cardhead"><div><h2>Next up</h2><p class="np-muted">Suggested practice</p></div></div>',
          '<div class="np-lesson"><span class="np-check">✓</span><div><strong>Solve two-step equations</strong><small>Algebra · 8 min</small></div></div>',
          '<div class="np-lesson"><span class="np-check">→</span><div><strong>Area of composite shapes</strong><small>Geometry · 10 min</small></div></div>',
          '<div class="np-lesson"><span class="np-check">→</span><div><strong>Compare fractions</strong><small>Number sense · 6 min</small></div></div>',
        '</aside>',
        '<footer class="np-bottom">NumberPath · Learning at your own pace</footer>',
      '</main>',
    '</div>'
  ].join('');
  document.body.appendChild(cover);

  function showCover() {
    cover.classList.add('np-visible');
    cover.setAttribute('aria-hidden', 'false');
  }

  function hideCover() {
    if (document.visibilityState === 'hidden' || !document.hasFocus()) return;
    cover.classList.remove('np-visible');
    cover.setAttribute('aria-hidden', 'true');
  }

  window.addEventListener('blur', showCover, true);
  window.addEventListener('focus', hideCover, true);
  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState === 'hidden') showCover();
    else hideCover();
  });

  // If the page loads in a background tab, cover it immediately.
  if (document.visibilityState === 'hidden' || !document.hasFocus()) showCover();
})();