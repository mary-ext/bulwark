// oazapfts error helpers.

import { HttpError } from '@oazapfts/runtime';

/** checks an oazapfts HTTP status. */
export const isStatus = (e: unknown, status: number): boolean => {
	return e instanceof HttpError && e.status === status;
};

/** extracts an API error message or returns `fallback`. */
export const errMsg = (e: unknown, fallback: string): string => {
	if (e instanceof HttpError) {
		const data = e.data as { error?: string } | undefined;
		return data?.error ?? fallback;
	}
	return fallback;
};
