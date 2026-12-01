(() => {
  'use strict';

  const byId = (id) => document.getElementById(id);

  function cleanVersion(value) {
    return String(value || '')
      .trim()
      .replace(/^v/i, '');
  }

  function shortRevision(payload, key) {
    return String(
      payload?.[`${key}_revision_short`]
      || payload?.[`${key}_revision`]
      || ''
    ).slice(0, 8);
  }

  function render(payload) {
    const card = byId('sb2-update-open');
    const currentElement = byId('sb2-version-current');
    const directionElement = byId('sb2-version-direction');
    const latestElement = byId('sb2-version-latest');
    const stateElement = byId('sb2-version-state');
    const hintElement = byId('sb2-update-hint');

    const current = cleanVersion(
      payload?.current
      || card?.dataset?.currentVersion
      || ''
    );

    const available = payload?.release_verified === true && !!payload?.update_available;
    const comparisonComplete = payload?.release_verified === true && payload?.comparison_complete !== false
      && payload?.update_reason !== 'check_incomplete';

    const currentRevision = shortRevision(
      payload,
      'current',
    );

    const latestRevision = shortRevision(
      payload,
      'latest',
    );

    if (currentElement) {


      currentElement.textContent = current ? `v${current}` : '—';
      currentElement.title = currentRevision
        ? `Installed version ${current || 'unknown'}, revision ${currentRevision}`
        : `Installed version ${current || 'unknown'}`;
    }

    if (directionElement) {
      directionElement.hidden = true;
    }

    if (latestElement) {
      latestElement.hidden = true;
      latestElement.textContent = '';
    }

    if (!available && !comparisonComplete) {
      if (stateElement) {
        stateElement.textContent = 'UNKNOWN';
        stateElement.classList.remove(
          'is-current',
          'is-update',
        );
        stateElement.classList.add('is-error');
      }

      if (hintElement) {
        hintElement.textContent = 'Signed release unavailable';
      }

      if (card) {
        card.dataset.updateAvailable = '0';
        card.dataset.target = payload?.target || 'latest';
        card.dataset.latestRevision = latestRevision;
        card.setAttribute(
          'aria-label',
          'WG Panel update status could not be verified'
        );
      }
      return;
    }

    if (available) {
      if (stateElement) {
        stateElement.textContent = 'UPDATE';
        stateElement.classList.remove(
          'is-current',
          'is-error',
        );
        stateElement.classList.add(
          'is-update',
        );
      }

      if (hintElement) {
        hintElement.textContent = 'New update available';
      }

      if (card) {
        card.dataset.updateAvailable = '1';
        card.dataset.target = payload?.target || 'latest';
        card.dataset.latestRevision = latestRevision;
        card.setAttribute(
          'aria-label',
          latestRevision
            ? `WG Panel update available, signed revision ${latestRevision}`
            : 'WG Panel update available'
        );
      }

      return;
    }

    if (stateElement) {
      stateElement.textContent = 'CURRENT';
      stateElement.classList.remove(
        'is-update',
        'is-error',
      );
      stateElement.classList.add(
        'is-current',
      );
    }

    if (hintElement) {
      hintElement.textContent = 'Signed release is current';
    }

    if (card) {
      card.dataset.updateAvailable = '0';
      card.dataset.target = payload?.target || 'latest';
      card.dataset.latestRevision = latestRevision;
      card.setAttribute(
        'aria-label',
        'WG Panel is current'
      );
    }
  }

  function renderFailure(error) {
    const directionElement = byId(
      'sb2-version-direction'
    );

    const latestElement = byId(
      'sb2-version-latest'
    );

    const stateElement = byId(
      'sb2-version-state'
    );

    const hintElement = byId(
      'sb2-update-hint'
    );

    if (directionElement) {
      directionElement.hidden = true;
    }

    if (latestElement) {
      latestElement.hidden = true;
      latestElement.textContent = '';
    }

    if (stateElement) {
      stateElement.textContent = 'UNKNOWN';
      stateElement.classList.remove(
        'is-current',
        'is-update',
      );
      stateElement.classList.add(
        'is-error',
      );
    }

    if (hintElement) {
      hintElement.textContent = (
        'Could not check signed releases'
      );

      hintElement.title = String(
        error?.message
        || error
        || 'Version check failed'
      );
    }
  }

  async function fetchJson(
    url,
    timeoutMs = 40000,
  ) {
    const controller = new AbortController();

    const timer = window.setTimeout(
      () => controller.abort(),
      timeoutMs,
    );

    try {
      const response = await fetch(
        url,
        {
          method: 'GET',
          credentials: 'same-origin',
          cache: 'no-store',
          headers: {
            Accept: 'application/json',
          },
          signal: controller.signal,
        },
      );

      let payload = {};

      try {
        payload = await response.json();
      } catch (_) {
        payload = {};
      }

      if (!response.ok) {
        throw new Error(
          payload?.detail
          || payload?.message
          || payload?.error
          || `HTTP ${response.status}`
        );
      }

      return payload;

    } finally {
      window.clearTimeout(timer);
    }
  }

  async function refreshSidebarVersion() {
    const stateElement = byId(
      'sb2-version-state'
    );

    const hintElement = byId(
      'sb2-update-hint'
    );

    if (stateElement) {
      stateElement.textContent = 'CHECKING';
      stateElement.classList.remove(
        'is-current',
        'is-update',
        'is-error',
      );
    }

    if (hintElement) {
      hintElement.textContent = (
        'Checking signed releases…'
      );

      hintElement.removeAttribute(
        'title'
      );
    }

    try {
      const payload = await fetchJson(
        `/api/panel/version?_=${Date.now()}`,
      );

      render(payload);

    } catch (error) {
      renderFailure(error);
    }
  }

  window.refreshPanelVersionBadge = (
    refreshSidebarVersion
  );

  if (document.readyState === 'loading') {
    document.addEventListener(
      'DOMContentLoaded',
      refreshSidebarVersion,
      {
        once: true,
      },
    );
  } else {
    refreshSidebarVersion();
  }

  window.addEventListener(
    'wg-panel-update-finished',
    () => {
      window.setTimeout(
        refreshSidebarVersion,
        800,
      );
    },
  );

  function renderDashboardVersion(payload) {
    const card = byId('panel-version-card');
    if (!card) return;

    const currentElement = byId('panel-version-current');
    const latestElement = byId('panel-version-latest');
    const statusElement = byId('panel-version-status');
    const noteElement = byId('panel-version-note');
    const releaseElement = byId('panel-version-release');

    const current = cleanVersion(
      payload?.current
      || card.dataset.currentVersion
      || ''
    );

    const available = payload?.release_verified === true && !!payload?.update_available;
    const comparisonComplete = payload?.release_verified === true && payload?.comparison_complete !== false
      && payload?.update_reason !== 'check_incomplete';
    const currentRevision = shortRevision(payload, 'current');
    const latestRevision = shortRevision(payload, 'latest');

    if (currentElement) {
      currentElement.textContent = current ? `v${current}` : '—';
    }

    if (latestElement) {
      latestElement.textContent = latestRevision || '';
    }

    if (statusElement) {
      statusElement.classList.remove(
        'is-current',
        'is-update',
        'is-checking',
        'is-error',
      );

      statusElement.textContent = available
        ? 'UPDATE'
        : comparisonComplete
          ? 'CURRENT'
          : 'UNKNOWN';
      statusElement.classList.add(
        available
          ? 'is-update'
          : comparisonComplete
            ? 'is-current'
            : 'is-error',
      );
    }

    if (noteElement) {
      if (available) {
        noteElement.textContent = latestRevision
          ? `New signed revision · ${latestRevision}`
          : 'New signed revision available';
      } else if (!comparisonComplete) {
        noteElement.textContent = 'Signed release unavailable';
      } else {
        noteElement.textContent = currentRevision
          ? `Signed revision · ${currentRevision}`
          : 'Signed release is current';
      }
    }

    if (releaseElement && payload?.latest_url) {
      releaseElement.href = payload.latest_url;
    }

    card.dataset.updateAvailable = available ? '1' : '0';
    card.dataset.target = payload?.target || 'latest';
  }

  function renderDashboardFailure(error) {
    const card = byId('panel-version-card');
    if (!card) return;

    const statusElement = byId('panel-version-status');
    const noteElement = byId('panel-version-note');

    if (statusElement) {
      statusElement.textContent = 'UNKNOWN';
      statusElement.classList.remove(
        'is-current',
        'is-update',
        'is-checking',
      );
      statusElement.classList.add('is-error');
    }

    if (noteElement) {
      noteElement.textContent = 'Could not check signed releases';
      noteElement.title = String(
        error?.message
        || error
        || 'Version check failed'
      );
    }
  }

  async function refreshDashboardVersion() {
    const card = byId('panel-version-card');
    if (!card) return;

    const statusElement = byId('panel-version-status');
    const noteElement = byId('panel-version-note');
    const refreshButton = byId('panel-version-refresh');

    if (statusElement) {
      statusElement.textContent = 'CHECKING';
      statusElement.classList.remove(
        'is-current',
        'is-update',
        'is-error',
      );
      statusElement.classList.add('is-checking');
    }

    if (noteElement) {
      noteElement.textContent = 'Checking signed releases…';
      noteElement.removeAttribute('title');
    }

    if (refreshButton) {
      refreshButton.disabled = true;
      refreshButton.classList.add('is-loading');
    }

    try {
      const payload = await fetchJson(
        `/api/panel/version?_=${Date.now()}`,
      );

      renderDashboardVersion(payload);
    } catch (error) {
      renderDashboardFailure(error);
    } finally {
      if (refreshButton) {
        refreshButton.disabled = false;
        refreshButton.classList.remove('is-loading');
      }
    }
  }

  window.refreshDashboardPanelVersion = refreshDashboardVersion;

  const dashboardRefreshButton = byId('panel-version-refresh');
  if (dashboardRefreshButton) {
    dashboardRefreshButton.addEventListener(
      'click',
      refreshDashboardVersion,
    );
  }

  if (document.readyState === 'loading') {
    document.addEventListener(
      'DOMContentLoaded',
      refreshDashboardVersion,
      { once: true },
    );
  } else {
    refreshDashboardVersion();
  }

  window.addEventListener(
    'wg-panel-update-finished',
    () => {
      window.setTimeout(
        refreshDashboardVersion,
        900,
      );
    },
  );

})();
