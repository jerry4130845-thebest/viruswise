export const DOWNLOAD_PERMISSION = { permissions: ['downloads'] };

export async function completedDownloadPath(id) {
  const [item] = await chrome.downloads.search({ id });
  if (!item || item.incognito || item.state !== 'complete' || item.exists === false) return null;
  const path = item.filename;
  // Chrome provides the absolute final path; never use download URLs or filenames from messages.
  return typeof path === 'string' && path.length <= 8192 && !/[\x00-\x1f\x7f]/.test(path)
    && /^(?:[a-z]:[\\/]|\\\\|\/)/i.test(path) ? path : null;
}
