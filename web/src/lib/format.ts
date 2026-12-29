export const num = (n: number): string => {
	return n.toLocaleString();
};

export const pct = (frac: number): string => {
	return (frac * 100).toFixed(1) + '%';
};

/** rounds shares with the largest-remainder method. */
export const sharePcts = (counts: number[], denom: number): number[] => {
	if (denom <= 0) {
		return counts.map(() => 0);
	}
	const exact = counts.map((c) => (c / denom) * 100);
	const floors = exact.map(Math.floor);
	const target = Math.round(exact.reduce((s, v) => s + v, 0));
	let leftover = target - floors.reduce((s, v) => s + v, 0);
	const order = exact.map((v, i) => ({ i, frac: v - Math.floor(v) })).sort((a, b) => b.frac - a.frac);
	for (const { i } of order) {
		if (leftover <= 0) {
			break;
		}
		floors[i] += 1;
		leftover -= 1;
	}
	return floors;
};

// reuse locale-aware duration formatters.
const unitFmt = (unit: string, max: number) =>
	new Intl.NumberFormat(undefined, {
		style: 'unit',
		unit,
		unitDisplay: 'short',
		maximumFractionDigits: max,
	});
const usFmt1 = unitFmt('microsecond', 1);
const usFmt0 = unitFmt('microsecond', 0);
const msFmt = unitFmt('millisecond', 1);
const sFmt = unitFmt('second', 2);

/** formats milliseconds with an appropriate unit. */
export const duration = (milliseconds: number | null | undefined): string => {
	if (milliseconds == null) {
		return '—';
	}
	if (milliseconds <= 0) {
		return msFmt.format(0);
	}
	if (milliseconds < 1) {
		const us = milliseconds * 1000;
		return (us < 10 ? usFmt1 : usFmt0).format(us);
	}
	if (milliseconds < 1000) {
		return msFmt.format(milliseconds);
	}
	return sFmt.format(milliseconds / 1000);
};

/** formats how long before `now` a time was. */
export const relTime = (epochMs: number, now: number): string => {
	const diff = Math.max(0, now - epochMs);
	const s = Math.floor(diff / 1000);
	if (s < 60) {
		return `${s}s ago`;
	}
	const m = Math.floor(s / 60);
	if (m < 60) {
		return `${m}m ago`;
	}
	const h = Math.floor(m / 60);
	if (h < 24) {
		return `${h}h ago`;
	}
	return new Date(epochMs).toLocaleDateString();
};

export const dateTime = (epochMs: number): string => {
	return new Date(epochMs).toLocaleString();
};

/** parse a comma-separated input into a trimmed, non-empty string list. */
export const parseList = (v: string): string[] => {
	return v
		.split(',')
		.map((s) => s.trim())
		.filter(Boolean);
};
