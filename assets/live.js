(() => {
    const panel = document.getElementById('opm-live');
    if (!panel) return;
    const rate = document.getElementById('opm-rate');
    const status = document.getElementById('opm-status');
    let timer, busy = false;
    function schedule() {
        clearTimeout(timer);
        if (+rate.value) timer = setTimeout(refresh, +rate.value * 1000);
    }
    async function refresh() {
        if (busy) return;
        if (document.hidden || panel.contains(document.activeElement)) return schedule();
        busy = true;
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 12000);
        try {
            const response = await fetch(panel.dataset.url, {signal:controller.signal, cache:'no-store'});
            const html = await response.text();
            if (!response.ok || !html.includes('opm-bar')) throw new Error();
            const duration = panel.querySelector('[name=minutes]')?.value;
            const expanded = new Set(Array.from(panel.querySelectorAll('details[open] > summary'), item => item.textContent));
            panel.innerHTML = html;
            panel.querySelectorAll('details > summary').forEach(item => { item.parentElement.open = expanded.has(item.textContent); });
            const next = panel.querySelector('[name=minutes]');
            if (duration && next) next.value = duration;
            status.textContent = '';
        } catch {
            status.textContent = 'Refresh failed. Showing previous data. Reload to reconnect.';
        } finally {
            clearTimeout(timeout);
            busy = false;
            schedule();
        }
    }
    rate.onchange = schedule;
    document.getElementById('opm-refresh').onclick = refresh;
    schedule();
})();
