import { useEffect } from 'react';
import { SITE_DESCRIPTION, SITE_NAME } from '../config';

/** Sets `document.title` and the meta description for the current page. */
export function usePageMeta(title: string | null, description: string = SITE_DESCRIPTION) {
  useEffect(() => {
    document.title = title
      ? `${title} · ${SITE_NAME}`
      : `${SITE_NAME} — self-hosted control panel for your Linux fleet`;
    let meta = document.querySelector<HTMLMetaElement>('meta[name="description"]');
    if (!meta) {
      meta = document.createElement('meta');
      meta.name = 'description';
      document.head.appendChild(meta);
    }
    meta.content = description;
  }, [title, description]);
}
