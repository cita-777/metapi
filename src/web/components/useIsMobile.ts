import { useEffect, useState } from 'react';

export function useIsMobile(breakpoint = 768) {
  const [isMobile, setIsMobile] = useState(() => (
    typeof window !== 'undefined' && window.innerWidth <= breakpoint
  ));

  useEffect(() => {
    const host = window;
    const media = host.matchMedia?.(`(max-width: ${breakpoint}px)`);
    const target = media ?? host;
    const event = media ? 'change' : 'resize';
    const update = () => setIsMobile(media?.matches ?? host.innerWidth <= breakpoint);

    update();
    target.addEventListener?.(event, update);
    return () => target.removeEventListener?.(event, update);
  }, [breakpoint]);

  return isMobile;
}
