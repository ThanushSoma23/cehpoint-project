import { useState } from 'react'

import { ApiError, addCaseComment } from '../api/client'
import type { CaseCommentItem } from '../types/soc'
import { formatUtcTimestamp } from '../utils/format'
import { StateBanner } from './StateBanner'

interface CaseCommentsPanelProps {
  caseId: string
  comments: CaseCommentItem[]
  defaultAuthor?: string | null
  onCommentAdded: () => void
}

export function CaseCommentsPanel({
  caseId,
  comments,
  defaultAuthor,
  onCommentAdded,
}: CaseCommentsPanelProps) {
  const [author, setAuthor] = useState(defaultAuthor || 'soc_analyst')
  const [content, setContent] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!content.trim()) {
      setErrorMsg('Comment content cannot be empty.')
      return
    }
    setSubmitting(true)
    setErrorMsg(null)
    try {
      await addCaseComment(caseId, {
        author: author.trim() || 'soc_analyst',
        content: content.trim(),
      })
      setContent('')
      onCommentAdded()
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Failed to save analyst note.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <section className="panel" aria-label="Analyst Comments and Notes">
      <div className="panel__header">
        <div>
          <h2 className="panel__title">Analyst Notes &amp; Comments ({comments.length})</h2>
          <p className="muted-text">
            Permanent chronological investigation notes recorded in SQLite and case audit history.
          </p>
        </div>
      </div>

      {comments.length === 0 ? (
        <StateBanner
          kind="empty"
          title="No analyst notes yet"
          message="Add investigative findings, ticket references, or containment actions below."
        />
      ) : (
        <ul className="comment-list">
          {comments.map((comment) => (
            <li key={comment.comment_id} className="comment-card">
              <div className="comment-card__header">
                <span className="badge badge--analyst">{comment.author}</span>
                <span className="mono muted-text">
                  {formatUtcTimestamp(comment.created_at)}
                </span>
              </div>
              <p className="comment-card__body">{comment.content}</p>
            </li>
          ))}
        </ul>
      )}

      <form className="workflow-form" style={{ marginTop: 14 }} onSubmit={handleSubmit}>
        {errorMsg && <StateBanner kind="error" title="Could not save comment" message={errorMsg} />}
        <div className="workflow-form__row">
          <label className="field" style={{ maxWidth: 240 }}>
            <span className="field__label">Author</span>
            <input
              type="text"
              className="input"
              value={author}
              onChange={(e) => setAuthor(e.target.value)}
              placeholder="soc_analyst"
            />
          </label>
        </div>
        <label className="field">
          <span className="field__label">Add Permanent Investigation Note</span>
          <textarea
            className="input textarea"
            rows={3}
            placeholder="Document host checks, user verification, or remediation steps..."
            value={content}
            onChange={(e) => setContent(e.target.value)}
          />
        </label>
        <div>
          <button type="submit" className="btn btn--primary btn--xs" disabled={submitting}>
            {submitting ? 'Saving Note...' : 'Add Comment'}
          </button>
        </div>
      </form>
    </section>
  )
}
