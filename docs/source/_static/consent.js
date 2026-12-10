// Loads Google ads and Google Analytics. Google's own message asks visitors for consent where the law requires it
// (AdSense > Privacy & messaging > European regulations). This file is the same on all documentation sites with ads.
(function () {
  'use strict';

  // The Google Analytics ID of each production host. Ads and analytics stay off on every other host, such as local
  // builds and previews. An empty ID means that the site has ads but no analytics.
  var sites = {
    'docs.lextudio.com': 'G-DFLYZZK12P',
    'server.jexusmanager.com': ''
  };
  if (!Object.prototype.hasOwnProperty.call(sites, location.hostname)) return;
  var id = sites[location.hostname];
  var loaded = false;

  function addScript(src, crossOrigin) {
    var script = document.createElement('script');
    script.async = true;
    if (crossOrigin) script.crossOrigin = crossOrigin;
    script.src = src;
    document.head.appendChild(script);
  }

  // The AdSense script also brings Google's message. It waits for the visitor's choice before it asks for ads.
  function loadAds() {
    var scripts = document.querySelectorAll('script[data-consent]');
    if (!scripts.length) {
      // This page has no places for ads, but it needs the message. Do not set pauseAdRequests here: it also stops the
      // message. Keep Auto ads off in AdSense, or Google adds ads to this page by itself.
      addScript('https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-8730896881590248',
        'anonymous');
      return;
    }
    // An ad needs its width, so show the places before the scripts run.
    document.querySelectorAll('[data-consent][hidden]').forEach(function (place) { place.hidden = false; });
    scripts.forEach(function (inert) {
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

  function stopAnalytics() {
    if (!id) return;
    window['ga-disable-' + id] = true;
    var parent = location.hostname.split('.').slice(1).join('.');
    document.cookie.split('; ').forEach(function (cookie) {
      var name = cookie.split('=')[0];
      if (!/^(_ga|_ga_.*)$/.test(name)) return;
      ['', '; domain=' + location.hostname, '; domain=' + parent].forEach(function (domain) {
        document.cookie = name + '=; path=/; max-age=0' + domain;
      });
    });
  }

  // Runs when Google knows that no consent is needed here, or when the visitor has made a choice.
  function updateAnalytics() {
    var values = window.googlefc.getGoogleConsentModeValues();
    // Every other status, such as "not configured", means no. Then a wrong setting in AdSense cannot skip the question.
    // The numbers are those of googlefc.ConsentModePurposeStatusEnum: 1 is granted, and 3 is not applicable.
    function state(value) { return value === 1 || value === 3 ? 'granted' : 'denied'; }
    if (state(values.analyticsStoragePurposeConsentStatus) === 'denied') {
      stopAnalytics();
      return;
    }
    window['ga-disable-' + id] = false;
    if (loaded) return;
    loaded = true;
    window.dataLayer = window.dataLayer || [];
    var gtag = function () { window.dataLayer.push(arguments); };
    gtag('consent', 'default', {
      analytics_storage: 'granted',
      ad_storage: state(values.adStoragePurposeConsentStatus),
      ad_user_data: state(values.adUserDataPurposeConsentStatus),
      ad_personalization: state(values.adPersonalizationPurposeConsentStatus)
    });
    gtag('js', new Date());
    gtag('config', id);
    addScript('https://www.googletagmanager.com/gtag/js?id=' + id);
  }

  // The button opens Google's message again, so it appears only where Google says that the European rules apply.
  function showSettings() {
    window.__tcfapi('addEventListener', 2, function (data, success) {
      if (!success || !data.gdprApplies) return;
      document.querySelectorAll('.cookie-settings').forEach(function (settings) { settings.hidden = false; });
    });
  }

  function start() {
    document.querySelectorAll('.cookie-settings').forEach(function (settings) {
      settings.addEventListener('click', function () {
        // Google deletes the old choice and asks again. Until there is a new choice, there is no consent.
        stopAnalytics();
        window.googlefc.callbackQueue.push(window.googlefc.showRevocationMessage);
      });
    });
    window.googlefc = window.googlefc || {};
    window.googlefc.callbackQueue = window.googlefc.callbackQueue || [];
    window.googlefc.callbackQueue.push({ CONSENT_API_READY: showSettings });
    if (id) window.googlefc.callbackQueue.push({ CONSENT_MODE_DATA_READY: updateAnalytics });
    loadAds();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
