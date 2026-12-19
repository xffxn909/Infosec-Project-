import { useState, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useForm } from 'react-hook-form'
import { Upload, FileText, X } from 'lucide-react'
import toast from 'react-hot-toast'
import { uploadDocument } from '../api/documents'

const ACCEPTED_TYPES = [
  'application/pdf',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'text/plain',
  'image/png',
  'image/jpeg',
]
const ACCEPTED_EXT = '.pdf,.docx,.txt,.png,.jpg,.jpeg'

export default function UploadPage() {
  const navigate = useNavigate()
  const [file, setFile] = useState(null)
  const [uploadProgress, setUploadProgress] = useState(0)
  const cache = useQueryClient()
  const fileInputRef = useRef(null)

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm()

  const uploadMutation = useMutation({
    mutationFn: (formData) =>
      uploadDocument(formData, {
        onUploadProgress: (e) => {
          if (e.total) setUploadProgress(Math.round((e.loaded / e.total) * 100))
        },
      }),
    onSuccess: (res) => {
      const data = res.data
      const docId = data?.document?.id || data?.id
      cache.invalidateQueries({ queryKey: ['documents'] })
      cache.invalidateQueries({ queryKey: ['audit-logs'] })
      toast.success('Document uploaded')
      navigate(docId ? '/documents/' + docId : '/documents')
    },
    onError: (err) => {
      setUploadProgress(0)
      toast.error(err.response?.data?.error || err.response?.data?.message || 'Upload failed')
    },
  })

  const onSubmit = async ({ title, description }) => {
    if (!file) {
      toast.error('Please select a file')
      return
    }
    const formData = new FormData()
    formData.append('file', file)
    formData.append('title', title)
    if (description) formData.append('description', description)
    setUploadProgress(0)
    uploadMutation.mutate(formData)
  }

  const selectFile = (files) => {
    if (files.length > 1) return toast.error('Choose one document at a time.')
    const f = files[0]
    if (f?.size >= 50 * 1024 * 1024) return toast.error('Choose a file under 50 MB.')
    if (!f) return
    if (!ACCEPTED_TYPES.includes(f.type) && !f.name.match(/\.(pdf|docx|txt|png|jpe?g)$/i)) {
      toast.error('Unsupported file type')
      return
    }
    setFile(f)
  }

  const removeFile = () => {
    setFile(null)
    setUploadProgress(0)
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  return (
    <div className="max-w-2xl mx-auto space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-gray-800">Upload Document</h2>
        <p className="text-sm text-gray-500 mt-1">
          Supported formats: PDF, DOCX, TXT, PNG, JPG
        </p>
      </div>

      <div className="bg-white rounded-xl shadow-sm border border-gray-100 p-6">
        <form onSubmit={handleSubmit(onSubmit)} className="space-y-5">
          {/* Title */}
          <div>
            <label htmlFor="title" className="block text-sm font-medium text-gray-700 mb-1">
              Title <span className="text-red-500">*</span>
            </label>
            <input
              type="text"
              id="title" {...register('title', { required: 'Title is required' })}
              className="w-full px-4 py-2.5 border border-gray-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-pine-500 text-sm"
              placeholder="Document title"
            />
            {errors.title && (
              <p className="text-red-500 text-xs mt-1">{errors.title.message}</p>
            )}
          </div>

          {/* Description */}
          <div>
            <label htmlFor="description" className="block text-sm font-medium text-gray-700 mb-1">
              Description
            </label>
            <textarea
              id="description" {...register('description')}
              rows={3}
              className="w-full px-4 py-2.5 border border-gray-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-pine-500 text-sm resize-none"
              placeholder="Optional description…"
            />
          </div>

          {/* File picker */}
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              File <span className="text-red-500">*</span>
            </label>
            {!file ? (
              <label
                htmlFor="fileInput"
                onDragOver={e => e.preventDefault()}
                onDrop={e => { e.preventDefault(); selectFile(e.dataTransfer.files) }}
                className="flex flex-col items-center justify-center w-full h-40 border-2 border-dashed border-gray-300 rounded-xl cursor-pointer hover:border-pine-400 hover:bg-pine-50 transition-colors"
              >
                <Upload size={32} className="text-gray-300 mb-2" />
                <p className="text-sm text-gray-500">Click to browse or drag & drop</p>
                <p className="text-xs text-gray-400 mt-1">PDF, DOCX, TXT, PNG, JPG · Under 50 MB</p>
                <input
                  id="fileInput"
                  type="file"
                  accept={ACCEPTED_EXT}
                  className="sr-only"
                  ref={fileInputRef}
                  onChange={e => selectFile(e.target.files)}
                />
              </label>
            ) : (
              <div className="flex items-center gap-3 p-4 bg-pine-50 border border-pine-200 rounded-xl">
                <FileText size={24} className="text-pine-500 flex-shrink-0" />
                <div className="flex-1 min-w-0">
                  <p className="text-sm font-medium text-gray-800 truncate">{file.name}</p>
                  <p className="text-xs text-gray-500">
                    {(file.size / 1024).toFixed(1)} KB
                  </p>
                </div>
                <button
                  type="button"
                  aria-label="Remove selected file" onClick={removeFile}
                  className="text-gray-400 hover:text-red-500"
                >
                  <X size={18} />
                </button>
              </div>
            )}
          </div>

          {/* Progress bar */}
          {uploadMutation.isPending && (
            <div>
              <div className="flex justify-between text-xs text-gray-500 mb-1">
                <span>Uploading…</span>
                <span>{uploadProgress}%</span>
              </div>
              <div className="w-full bg-gray-200 rounded-full h-2">
                <div
                  className="bg-pine-500 h-2 rounded-full transition-all duration-200"
                  style={{ width: `${uploadProgress}%` }}
                />
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={uploadMutation.isPending || !file}
            className="w-full py-2.5 px-4 bg-pine-500 hover:bg-pine-600 disabled:bg-pine-300 text-white font-medium rounded-lg transition-colors text-sm flex items-center justify-center gap-2"
          >
            {uploadMutation.isPending ? (
              <>
                <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white" />
                Uploading…
              </>
            ) : (
              <>
                <Upload size={16} />
                Upload Document
              </>
            )}
          </button>
        </form>
      </div>
    </div>
  )
}
