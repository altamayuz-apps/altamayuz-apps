/* متجر التميز — حقن كتل لوحة البناء وروابط الصفحات الجديدة.
   يقرأ الكتل المفعّلة من الخادم ويضع كل كتلة في موقعها:
   header / footer / body / موقع يدوي بمحدد عنصر. */
(function () {
  var API_URL = 'https://script.google.com/macros/s/AKfycbyexfgoVYTr-Lpuo5X9xWq69GJAxdRiOiRo2na0CgJKmhsxH_2w4oMc2dXqSG06MARw/exec';
  var page = (location.pathname.split('/').pop() || 'index.html').toLowerCase();
  if (!page) page = 'index.html';
  var slug = '';
  try { slug = new URLSearchParams(location.search).get('slug') || ''; } catch (e) {}

  function esc(v) {
    return String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function targetMatches(b) {
    var t = String(b.targetPage || 'all').toLowerCase();
    if (t === 'all') return page !== 'builder.html';
    if (t.indexOf('page:') === 0) return page === 'page.html' && slug === t.slice(5);
    return t === page;
  }
  function anchorFor(b) {
    if (b.location === 'header') return document.querySelector('header') || document.body;
    if (b.location === 'footer') {
      var f = document.querySelector('footer');
      if (!f) {
        f = document.createElement('footer');
        f.style.cssText = 'max-width:900px;margin:30px auto;padding:0 14px 40px;text-align:center';
        document.body.appendChild(f);
      }
      return f;
    }
    if (b.location === 'manual' && b.selector) {
      try { return document.querySelector(b.selector); } catch (e) { return null; }
    }
    return document.querySelector('main') || document.body;
  }
  function place(el, b) {
    var anchor = anchorFor(b);
    if (!anchor) return;
    if (b.location === 'manual') {
      if (b.position === 'before' && anchor.parentNode) anchor.parentNode.insertBefore(el, anchor);
      else if (b.position === 'after' && anchor.parentNode) anchor.parentNode.insertBefore(el, anchor.nextSibling);
      else if (b.position === 'inside-start') anchor.insertBefore(el, anchor.firstChild);
      else anchor.appendChild(el);
    } else if (b.location === 'header') {
      anchor.appendChild(el);
    } else {
      anchor.appendChild(el);
    }
  }
  function renderBlock(b) {
    try {
      if (b.kind === 'css') {
        var style = document.createElement('style');
        style.setAttribute('data-builder-block', b.id);
        style.textContent = b.code || '';
        document.head.appendChild(style);
        return;
      }
      if (b.kind === 'js') {
        var script = document.createElement('script');
        script.setAttribute('data-builder-block', b.id);
        script.textContent = b.code || '';
        place(script, b);
        return;
      }
      var wrap = document.createElement('div');
      wrap.setAttribute('data-builder-block', b.id);
      if (b.kind === 'link') {
        var lm = {};
        try { lm = JSON.parse(b.code || '{}'); } catch (e) { lm = {}; }
        if (!lm.url || !lm.text) return;
        var color = /^#[0-9a-fA-F]{6}$/.test(lm.color || '') ? lm.color : '';
        var style = lm.style === 'text'
          ? 'font-weight:800;text-decoration:underline' + (color ? ';color:' + color : '')
          : 'display:inline-block;padding:12px 26px;border-radius:999px;font-weight:800;text-decoration:none;color:#fff;background:' + (color || '#047857');
        wrap.innerHTML = '<a href="' + esc(lm.url) + '"' +
          (lm.target === '_blank' ? ' target="_blank" rel="noopener"' : '') +
          ' style="' + style + '">' + esc(lm.text) + '</a>';
        wrap.style.cssText = 'margin:16px auto;max-width:900px;padding:0 14px;text-align:center';
      } else if (b.kind === 'image' || b.kind === 'banner') {
        var meta = {};
        try { meta = JSON.parse(b.code || '{}'); } catch (e) { meta = {}; }
        if (!meta.src) return;
        var inner = '<img src="' + esc(meta.src) + '" alt="' + esc(meta.alt || '') +
          '" loading="lazy" decoding="async" style="width:100%;display:block;border-radius:' +
          (b.kind === 'banner' ? '26px' : '18px') + '">';
        if (meta.text) inner += '<div style="font-weight:800;font-size:18px;line-height:1.9;padding:12px 4px 0">' + esc(meta.text) + '</div>';
        wrap.innerHTML = meta.link
          ? '<a href="' + esc(meta.link) + '" style="display:block;text-decoration:none;color:inherit">' + inner + '</a>'
          : inner;
        wrap.style.cssText = 'margin:16px auto;max-width:900px;padding:0 14px';
      } else {
        wrap.innerHTML = b.code || '';
      }
      place(wrap, b);
    } catch (e) { /* كتلة خاطئة لا تعطّل المتجر */ }
  }
  function renderPageLinks(pages) {
    var top = (pages || []).filter(function (p) { return !p.parentSlug; });
    var navPages = top.filter(function (p) { return p.placement === 'nav'; });
    var footerPages = top.filter(function (p) { return p.placement === 'footer'; });
    if (navPages.length) {
      var bar = document.createElement('nav');
      bar.setAttribute('data-builder-pages', 'nav');
      bar.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap;justify-content:center;margin:14px auto;max-width:900px;padding:0 14px';
      bar.innerHTML = navPages.map(function (p) {
        return '<a href="page.html?slug=' + encodeURIComponent(p.slug) +
          '" style="border:1px solid rgba(127,127,127,.35);border-radius:999px;padding:8px 16px;font-weight:800;text-decoration:none;color:inherit">' +
          esc(p.title) + '</a>';
      }).join('');
      var header = document.querySelector('header');
      if (header && header.parentNode) header.parentNode.insertBefore(bar, header.nextSibling);
      else document.body.insertBefore(bar, document.body.firstChild);
    }
    if (footerPages.length) {
      var f = document.querySelector('footer');
      if (!f) {
        f = document.createElement('footer');
        f.style.cssText = 'max-width:900px;margin:30px auto;padding:0 14px 40px;text-align:center';
        document.body.appendChild(f);
      }
      var links = document.createElement('div');
      links.setAttribute('data-builder-pages', 'footer');
      links.style.cssText = 'display:flex;gap:14px;flex-wrap:wrap;justify-content:center;margin-top:14px;font-weight:800';
      links.innerHTML = footerPages.map(function (p) {
        return '<a href="page.html?slug=' + encodeURIComponent(p.slug) +
          '" style="color:inherit">' + esc(p.title) + '</a>';
      }).join('');
      f.appendChild(links);
    }
  }
  function apply(data) {
    if (!data || data.error) return;
    (data.blocks || []).filter(targetMatches).forEach(renderBlock);
    renderPageLinks(data.pages || []);
  }
  function load() {
    var cached = null;
    try {
      cached = JSON.parse(sessionStorage.getItem('altamayuz-builder') || 'null');
      if (cached && Date.now() - cached.at < 60000) { apply(cached.data); return; }
    } catch (e) {}
    var cb = 'builderCb' + Math.random().toString(36).slice(2);
    var script = document.createElement('script');
    window[cb] = function (d) {
      delete window[cb];
      if (script.parentNode) script.parentNode.removeChild(script);
      try { sessionStorage.setItem('altamayuz-builder', JSON.stringify({ at: Date.now(), data: d })); } catch (e) {}
      apply(d);
    };
    script.onerror = function () { delete window[cb]; };
    script.src = API_URL + '?format=jsonp&callback=' + cb + '&action=builderPublic';
    document.body.appendChild(script);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', load);
  else load();
})();
