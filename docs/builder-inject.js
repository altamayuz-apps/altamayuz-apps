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
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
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
      if (!document.getElementById('builder-guard')) {
        var guard = document.createElement('style');
        guard.id = 'builder-guard';
        guard.textContent = '[data-builder-block]{max-width:100%;box-sizing:border-box;overflow-x:auto}' +
          '[data-builder-block] img,[data-builder-block] iframe,[data-builder-block] video,' +
          '[data-builder-block] table{max-width:100%!important}';
        document.head.appendChild(guard);
      }
      if (b.kind === 'bgstyle') {
        var bm = {};
        try { bm = JSON.parse(b.code || '{}'); } catch (e) { bm = {}; }
        var host = b.location === 'manual' ? anchorFor(b)
          : b.location === 'header' ? document.querySelector('header')
          : b.location === 'footer' ? document.querySelector('footer')
          : document.body;
        if (!host) return;
        var hex = function (v, d) { return /^#[0-9a-fA-F]{6}$/.test(v || '') ? v : d; };
        if (bm.mode === 'gradient') {
          host.style.backgroundImage = 'linear-gradient(' + (Number(bm.angle) || 135) + 'deg,' +
            hex(bm.color, '#047857') + ',' + hex(bm.color2, '#065f46') + ')';
        } else if (bm.mode === 'image' && /^https:\/\//i.test(bm.image || '')) {
          host.style.backgroundImage = 'url("' + String(bm.image).replace(/"/g, '') + '")';
          host.style.backgroundSize = ['cover', 'contain', 'auto'].indexOf(bm.size) !== -1 ? bm.size : 'cover';
          host.style.backgroundRepeat = bm.repeat || 'no-repeat';
          host.style.backgroundPosition = bm.position || 'center';
        } else {
          host.style.backgroundColor = hex(bm.color, '#047857');
          host.style.backgroundImage = 'none';
        }
        host.setAttribute('data-builder-bg', b.id);
        return;
      }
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
        script.textContent = '(function(){try{\n' + (b.code || '') + '\n}catch(e){}})();';
        place(script, b);
        return;
      }
      var wrap = document.createElement('div');
      wrap.setAttribute('data-builder-block', b.id);
      if (b.kind === 'iframe') {
        var fm = {};
        try { fm = JSON.parse(b.code || '{}'); } catch (e) { fm = {}; }
        if (!/^https:\/\//i.test(fm.url || '')) return;
        var frame = document.createElement('iframe');
        frame.src = fm.url;
        frame.title = fm.title || 'إطار مضمّن';
        frame.loading = 'lazy';
        frame.referrerPolicy = 'strict-origin-when-cross-origin';
        frame.setAttribute('sandbox', 'allow-scripts allow-popups allow-forms');
        frame.setAttribute('allowfullscreen', '');
        var w = fm.fullscreen ? '100%' : (Number(fm.width) || 100) + (fm.widthUnit || '%');
        var h = fm.fullscreen ? '100dvh' : (Number(fm.height) || 70) + (fm.heightUnit || 'vh');
        frame.style.cssText = 'display:block;width:' + w + ';height:' + h +
          ';max-width:100%;box-sizing:border-box;border:' + (Number(fm.border) || 0) +
          'px solid rgba(127,127,127,.35);border-radius:' + (Number(fm.radius) || 0) + 'px;background:#fff';
        wrap.style.cssText = 'margin:16px auto;max-width:100%;padding:0 14px';
        wrap.appendChild(frame);
      } else if (b.kind === 'link') {
        var lm = {};
        try { lm = JSON.parse(b.code || '{}'); } catch (e) { lm = {}; }
        if (!lm.text || !(/^(https:\/\/|page\.html\?slug=[a-z0-9-]+$|[a-z0-9_-]+\.html(\?[a-z0-9_=&%-]*)?$)/i.test(lm.url || ''))) return;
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
        if (!/^https:\/\//i.test(meta.src || '')) return;
        var inner = '<img src="' + esc(meta.src) + '" alt="' + esc(meta.alt || '') +
          '" loading="lazy" decoding="async" style="width:100%;display:block;border-radius:' +
          (b.kind === 'banner' ? '26px' : '18px') + '">';
        if (meta.text) inner += '<div style="font-weight:800;font-size:18px;line-height:1.9;padding:12px 4px 0">' + esc(meta.text) + '</div>';
        wrap.innerHTML = (/^(https:\/\/|page\.html\?slug=[a-z0-9-]+$|[a-z0-9_-]+\.html(\?[a-z0-9_=&%-]*)?$)/i.test(meta.link || ''))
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
