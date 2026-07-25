import React, { useState } from 'react'
import { Upload, X, File, ShieldCheck } from 'lucide-react'

interface UploadWizardProps {
  onUploadSuccess: (files: { name: string; size: number; format: string }[], rawFile: File) => void;
  onClose: () => void;
}

export const UploadWizard: React.FC<UploadWizardProps> = ({ onUploadSuccess, onClose }) => {
  const [selectedFiles, setSelectedFiles] = useState<{ name: string; size: number; format: string }[]>([]);
  const [rawFiles, setRawFiles] = useState<File[]>([]);

  const getFormatBadge = (filename: string) => {
    const ext = filename.split('.').pop()?.toLowerCase();
    if (ext === 'evtx') return 'EVTX Log Binary';
    if (ext === 'json') return 'JSON Telemetry';
    if (ext === 'csv') return 'CSV Spreadsheet';
    if (ext === 'zip') return 'ZIP Archive';
    return 'Raw Log';
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files) {
      const filesArr = Array.from(e.target.files);
      setRawFiles(prev => [...prev, ...filesArr]);
      
      const mappedArr = filesArr.map(file => ({
        name: file.name,
        size: Number((file.size / (1024 * 1024)).toFixed(2)),
        format: getFormatBadge(file.name)
      }));
      setSelectedFiles(prev => [...prev, ...mappedArr]);
    }
  };

  const handleUploadSubmit = () => {
    if (rawFiles.length === 0) return;
    onUploadSuccess(selectedFiles, rawFiles[0]);
  };

  return (
    <div className="fixed inset-0 bg-slate-900/60 backdrop-blur-sm flex items-center justify-center z-50 p-4 font-sans">
      <div className="bg-slate-100 border border-slate-300 rounded-2xl w-full max-w-lg p-6 flex flex-col gap-6 relative shadow-2xl">
        <button 
          onClick={onClose} 
          className="absolute top-4 right-4 p-1.5 rounded-lg hover:bg-slate-200 text-slate-500 hover:text-slate-900 cursor-pointer transition-colors"
        >
          <X className="w-5 h-5" />
        </button>

        <div>
          <h2 className="text-lg font-black text-slate-900 tracking-tight">Import Telemetry</h2>
          <p className="text-xs text-slate-600 font-bold mt-1">Upload Sysmon, EVTX, CSV, or ZIP logs to build a new investigation.</p>
        </div>

        {/* Drag and drop zone */}
        <>
          <label className="border-2 border-dashed border-slate-300 hover:border-purple-600 rounded-xl p-8 flex flex-col items-center justify-center gap-3 cursor-pointer transition-all bg-slate-200/50 hover:bg-slate-200/80">
            <input type="file" multiple onChange={handleFileChange} className="hidden" />
            <div className="p-3 rounded-full bg-purple-100 text-purple-700">
              <Upload className="w-8 h-8" />
            </div>
            <div className="text-center">
              <span className="text-sm font-extrabold text-slate-900 block">Drag & Drop Logs here</span>
              <span className="text-xs text-slate-600 font-mono font-bold">or click to browse from files</span>
            </div>
          </label>

          {/* Selected files preview */}
          {selectedFiles.length > 0 && (
            <div className="space-y-2 max-h-40 overflow-y-auto">
              <span className="text-[10px] text-slate-600 font-mono font-extrabold uppercase block">STAGED FILES ({selectedFiles.length})</span>
              {selectedFiles.map((file, idx) => (
                <div key={idx} className="p-3 bg-slate-200/80 border border-slate-300 rounded-lg flex items-center justify-between text-xs font-mono">
                  <div className="flex items-center gap-3 min-w-0">
                    <File className="w-4 h-4 text-purple-700 shrink-0" />
                    <span className="font-extrabold text-slate-900 truncate">{file.name}</span>
                  </div>
                  <div className="flex items-center gap-3 text-[10px] text-slate-600 font-bold">
                    <span>{file.size} MB</span>
                    <span className="px-2 py-0.5 bg-purple-100 text-purple-800 rounded font-extrabold border border-purple-300">{file.format}</span>
                  </div>
                </div>
              ))}
            </div>
          )}

          <button
            onClick={handleUploadSubmit}
            disabled={selectedFiles.length === 0}
            className={`w-full py-3 rounded-xl text-xs font-extrabold transition-all flex items-center justify-center gap-2 cursor-pointer shadow-xs ${
              selectedFiles.length === 0 
                ? 'bg-slate-300 text-slate-500 cursor-not-allowed'
                : 'bg-purple-600 hover:bg-purple-700 text-white shadow-md'
            }`}
          >
            <ShieldCheck className="w-4 h-4" />
            Start Ingestion Pipeline
          </button>
        </>
      </div>
    </div>
  )
}
