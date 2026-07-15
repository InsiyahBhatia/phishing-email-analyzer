import type { ReactNode } from 'react';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';

export function Layout({
  title,
  subtitle,
  hideHeader,
  children,
}: {
  title?: string;
  subtitle?: string;
  hideHeader?: boolean;
  children: ReactNode;
}) {
  return (
    <div className="flex h-screen w-full bg-[#060A13] text-white overflow-hidden">
      <Sidebar />
      <div className="flex flex-1 flex-col min-w-0">
        {!hideHeader && <Topbar title={title || ''} subtitle={subtitle} />}
        <main className={`flex-1 overflow-y-auto px-6 lg:px-8 ${hideHeader ? 'py-0' : 'py-6'}`}>
          {children}
        </main>
      </div>
    </div>
  );
}
