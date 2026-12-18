// Direct API URL is used only when the page is served from localhost; on CloudFront the same-origin /api path is used.
const DIRECT = 'https://wrnpu41q47.execute-api.ap-south-1.amazonaws.com';
const local = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
export const API_BASE = local ? DIRECT : '';
export const POLL_SHARED_MS = 5000;
export const POLL_MINE_MS = 4000;
export const SLOW_AFTER_MS = 3 * 60 * 1000;
export const INCIDENT_TTL_MS = 30 * 60 * 1000;
export const STORE_KEY = 'cloudwatch.incident';
