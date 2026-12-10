// Asks before anything from Google loads. This file is the same on all documentation sites, because the sites on
// docs.lextudio.com share one origin, and so one choice.
(function () {
  'use strict';

  // The Google Analytics ID of each production host. Analytics and ads stay off on every other host, such as local
  // builds and previews. An empty ID means that the site has ads but no analytics.
  var sites = {
    'docs.lextudio.com': 'G-DFLYZZK12P',
    'docs.dockpanelsuite.com': 'G-KNTSPPP1MB',
    'server.jexusmanager.com': ''
  };
  var key = 'google-consent';
  var notice = null;
  var loaded = false;

  function stored() {
    // Reading fails if the browser blocks site data. Then there is no consent.
    try { return localStorage.getItem(key); } catch (e) { return null; }
  }

  // Nothing may call this before the visitor has accepted.
  function load() {
    if (loaded || !Object.prototype.hasOwnProperty.call(sites, location.hostname)) return;
    loaded = true;
    var id = sites[location.hostname];
    if (id) {
      window.dataLayer = window.dataLayer || [];
      var gtag = function () { window.dataLayer.push(arguments); };
      gtag('js', new Date());
      gtag('config', id);
      var script = document.createElement('script');
      script.async = true;
      script.src = 'https://www.googletagmanager.com/gtag/js?id=' + id;
      document.head.appendChild(script);
    }
    // The templates mark the ads with data-consent. An ad needs its width, so show the places before the scripts run.
    document.querySelectorAll('[data-consent][hidden]').forEach(function (place) { place.hidden = false; });
    document.querySelectorAll('script[data-consent]').forEach(function (inert) {
      // A browser runs a script only if it is a new element with a script type.
      var active = document.createElement('script');
      if (inert.src) {
        active.async = true;
        active.crossOrigin = inert.crossOrigin;
        active.src = inert.src;
      } else {
        active.textContent = inert.textContent;
      }
      inert.replaceWith(active);
    });
  }

  // Deletes what Google Analytics and Google ads store for this site.
  function deleteGoogleData() {
    var parent = location.hostname.split('.').slice(1).join('.');
    document.cookie.split('; ').forEach(function (cookie) {
      var name = cookie.split('=')[0];
      if (!/^(_ga|_ga_.*|_gcl_.*|__gads|__gpi|__gpi_optout|__eoi|FCCDCF|FCNEC)$/.test(name)) return;
      ['', '; domain=' + location.hostname, '; domain=' + parent].forEach(function (domain) {
        document.cookie = name + '=; path=/; max-age=0' + domain;
      });
    });
    try {
      Object.keys(localStorage).forEach(function (name) {
        if (/^(google_|goog_)/.test(name)) localStorage.removeItem(name);
      });
    } catch (e) { /* The browser blocks site data, so there is none. */ }
  }

  function choose(choice) {
    var before = stored();
    try { localStorage.setItem(key, choice); } catch (e) { /* The notice comes back on the next page. */ }
    notice.remove();
    notice = null;
    if (choice === 'accepted') {
      load();
    } else {
      deleteGoogleData();
      // Only a new page load stops the scripts of Google that already run.
      if (loaded || before === 'accepted') location.reload();
    }
  }

  function button(text, choice) {
    var element = document.createElement('button');
    element.type = 'button';
    element.textContent = text;
    element.addEventListener('click', function () { choose(choice); });
    return element;
  }

  function ask() {
    if (notice) return;
    var links = document.querySelector('.cookie-links');
    var text = document.createElement('p');
    text.textContent = links.hasAttribute('data-ads')
      ? 'May this site use Google Analytics and show Google ads? Both set cookies. Analytics tells us which pages are ' +
        'read, and ads help to pay for the site. The documentation is the same without them. '
      : 'May this site use Google Analytics? It sets cookies and tells us which pages are read. The site works the ' +
        'same without it. ';
    var privacy = document.createElement('a');
    privacy.href = links.querySelector('a').href;
    privacy.textContent = 'Privacy';
    text.appendChild(privacy);

    var buttons = document.createElement('div');
    buttons.className = 'cookie-buttons';
    buttons.append(button('Reject', 'rejected'), button('Accept', 'accepted'));

    notice = document.createElement('section');
    notice.className = 'cookie-notice';
    notice.setAttribute('aria-label', 'Cookies');
    notice.tabIndex = -1;
    notice.append(text, buttons);
    // First in the page, so that the Tab key reaches it first.
    document.body.prepend(notice);
  }

  function start() {
    var choice = stored();
    if (choice === 'accepted') {
      load();
    } else {
      // Also removes the cookies of visits before there was a choice.
      deleteGoogleData();
      if (choice !== 'rejected') ask();
    }
    document.querySelectorAll('.cookie-settings').forEach(function (settings) {
      settings.hidden = false;
      settings.addEventListener('click', function () {
        ask();
        notice.focus();
      });
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
