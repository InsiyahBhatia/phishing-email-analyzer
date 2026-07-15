import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { ToastProvider } from '@/context/ToastContext';
import Dashboard from '@/pages/Dashboard';
import UploadPage from '@/pages/Upload';
import AnalysisResult from '@/pages/AnalysisResult';
import History from '@/pages/History';

export default function App() {
  return (
    <ToastProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/upload" element={<UploadPage />} />
          <Route path="/analysis/:id" element={<AnalysisResult />} />
          <Route path="/history" element={<History />} />
        </Routes>
      </BrowserRouter>
    </ToastProvider>
  );
}
