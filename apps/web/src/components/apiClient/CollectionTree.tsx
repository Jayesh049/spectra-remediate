'use client';

import { useEffect, useState } from 'react';
import type { CollectionDetail, CollectionSummary, Folder, SavedRequest } from '@/lib/apiClientApi';

type Props = {
  collections: CollectionSummary[];
  selectedId: string;
  detail: CollectionDetail | null;
  activeRequestId: string | null;
  canWrite: boolean;
  onSelect: (id: string) => void;
  onCreate: (name: string) => Promise<void>;
  onRename: (id: string, name: string) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
  onNewFolder: (parentId: string | null, name: string) => Promise<void>;
  onRenameFolder: (id: string, name: string) => Promise<void>;
  onDeleteFolder: (id: string) => Promise<void>;
  onOpenRequest: (request: SavedRequest) => void;
  onDeleteRequest: (id: string) => Promise<void>;
  onImport: () => void;
  onExport: () => void;
  onHistory: () => void;
  onNewRequest: () => void;
  /** Send every request in the selected collection. Absent when the role cannot send. */
  onRun?: () => void;
  /** A run of this collection is starting or going: Run waits for it. */
  runBusy: boolean;
  /** Show the earlier runs of the selected collection. */
  onShowRuns: () => void;
};

/** The left column: which collection, and its folders and requests as a tree. */
export function CollectionTree(props: Props) {
  const { collections, selectedId, detail, activeRequestId, canWrite } = props;
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState('');
  const [renaming, setRenaming] = useState(false);
  const [renameTo, setRenameTo] = useState('');
  const [folderFor, setFolderFor] = useState<string | null | undefined>(undefined);
  const [folderName, setFolderName] = useState('');
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');

  // A form opened for one collection never acts on another: switching collection closes it.
  useEffect(() => {
    setRenaming(false);
    setFolderFor(undefined);
    setFolderName('');
    setProblem('');
  }, [selectedId]);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setProblem('');
    try {
      await fn();
    } catch (e) {
      setProblem(e instanceof Error ? e.message : 'That did not work.');
    } finally {
      setBusy(false);
    }
  };

  const selected = collections.find((c) => c.id === selectedId);
  const folderBeingAdded = folderFor ? detail?.folders.find((f) => f.id === folderFor) : undefined;

  return (
    <div className="stack-gap" style={{ gap: 'var(--space-3)' }}>
      <div className="panel-head" style={{ padding: 'var(--space-3) var(--space-4) 0' }}>
        <div className="metric-label">Collections</div>
        <button type="button" className="ghost-btn" onClick={props.onHistory} data-testid="apic-history-open" title="Every send, newest first">
          History
        </button>
      </div>
      <div className="stack-gap" style={{ padding: '0 var(--space-4)', gap: 'var(--space-2)' }}>
        <select className="select" value={selectedId} onChange={(e) => props.onSelect(e.target.value)} data-testid="apic-collection-select" aria-label="Collection">
          <option value="">{collections.length ? 'Choose a collection' : 'No collection yet'}</option>
          {collections.map((c) => (
            <option key={c.id} value={c.id}>
              {c.name} ({c.requests})
            </option>
          ))}
        </select>
        <div className="apic-toolbar">
          {canWrite && (
            <button type="button" className="btn btn-small" onClick={() => setCreating((v) => !v)} data-testid="apic-new-collection" aria-expanded={creating}>
              New
            </button>
          )}
          {canWrite && (
            <button type="button" className="btn btn-small" onClick={props.onImport} data-testid="apic-import-open">
              Import
            </button>
          )}
          {selected && props.onRun && selected.requests > 0 && (
            <button type="button" className="btn btn-small btn-primary" onClick={props.onRun} disabled={props.runBusy} data-testid="apic-run-collection" title={props.runBusy ? 'A run of this collection is going' : 'Send every request in this collection, in order. Redirects are not followed in a run: a 3xx is the answer.'}>
              {props.runBusy ? 'Running…' : 'Run'}
            </button>
          )}
          {selected && (
            <button type="button" className="btn btn-small" onClick={props.onShowRuns} data-testid="apic-runs-open" title="Earlier runs of this collection">
              Runs
            </button>
          )}
          {selected && (
            <button type="button" className="btn btn-small" onClick={props.onExport} data-testid="apic-export">
              Export
            </button>
          )}
          {selected && canWrite && (
            <button
              type="button"
              className="btn btn-small"
              aria-expanded={renaming}
              onClick={() => {
                setRenameTo(selected.name);
                setRenaming((v) => !v);
              }}
            >
              Rename
            </button>
          )}
          {selected && canWrite && (
            <button
              type="button"
              className="btn btn-small btn-danger"
              onClick={() => {
                if (window.confirm(`Remove the collection "${selected.name}" with its ${selected.requests} request(s)? History stays.`)) void run(() => props.onDelete(selected.id));
              }}
              data-testid="apic-delete-collection"
            >
              Delete
            </button>
          )}
        </div>
        {creating && (
          <form
            className="apic-toolbar"
            onSubmit={(e) => {
              e.preventDefault();
              if (!newName.trim() || busy) return;
              void run(async () => {
                await props.onCreate(newName.trim());
                setNewName('');
                setCreating(false);
              });
            }}
          >
            <input className="input apic-grow" value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="collection name" aria-label="New collection name" data-testid="apic-new-collection-name" autoFocus />
            <button type="submit" className="btn btn-small btn-primary" disabled={busy || !newName.trim()} data-testid="apic-new-collection-create">
              Create
            </button>
          </form>
        )}
        {renaming && selected && (
          <form
            className="apic-toolbar"
            onSubmit={(e) => {
              e.preventDefault();
              if (!renameTo.trim() || busy) return;
              const id = selected.id;
              void run(async () => {
                await props.onRename(id, renameTo.trim());
                setRenaming(false);
              });
            }}
          >
            <input className="input apic-grow" value={renameTo} onChange={(e) => setRenameTo(e.target.value)} aria-label={`New name for ${selected.name}`} data-testid="apic-rename-collection" autoFocus />
            <button type="submit" className="btn btn-small btn-primary" disabled={busy || !renameTo.trim()}>
              Rename
            </button>
          </form>
        )}
        {problem && <div className="error apic-wrap">{problem}</div>}
      </div>

      {detail && (
        <div style={{ padding: '0 var(--space-3) var(--space-3)' }}>
          <div className="apic-toolbar" style={{ padding: '0 4px 6px' }}>
            <button type="button" className="ghost-btn" onClick={props.onNewRequest} data-testid="apic-new-request" title="Start a new request in this collection">
              + request
            </button>
            {canWrite && (
              <button
                type="button"
                className="ghost-btn"
                onClick={() => {
                  setFolderFor(folderFor === null ? undefined : null);
                  setFolderName('');
                }}
                data-testid="apic-new-folder"
              >
                + folder
              </button>
            )}
          </div>
          {folderFor !== undefined && (
            <form
              className="apic-toolbar"
              style={{ padding: '0 4px 6px' }}
              onSubmit={(e) => {
                e.preventDefault();
                if (!folderName.trim() || busy) return;
                void run(async () => {
                  await props.onNewFolder(folderFor, folderName.trim());
                  setFolderFor(undefined);
                  setFolderName('');
                });
              }}
            >
              <input
                className="input apic-grow"
                value={folderName}
                onChange={(e) => setFolderName(e.target.value)}
                placeholder={folderBeingAdded ? `folder inside ${folderBeingAdded.name}` : 'folder name'}
                aria-label={folderBeingAdded ? `New folder inside ${folderBeingAdded.name}` : 'New folder name'}
                data-testid="apic-new-folder-name"
                autoFocus
              />
              <button type="submit" className="btn btn-small btn-primary" disabled={busy || !folderName.trim()} data-testid="apic-new-folder-create">
                Add
              </button>
            </form>
          )}
          <div className="apic-tree-scroll">
            <Tree
              parentId={null}
              folders={detail.folders}
              requests={detail.requests}
              activeRequestId={activeRequestId}
              canWrite={canWrite}
              onOpen={props.onOpenRequest}
              onDeleteRequest={(id) => void run(() => props.onDeleteRequest(id))}
              onDeleteFolder={(id) => void run(() => props.onDeleteFolder(id))}
              onRenameFolder={(id, name) => run(() => props.onRenameFolder(id, name))}
              onAddFolder={(id) => {
                setFolderFor(id);
                setFolderName('');
              }}
            />
          </div>
          {!detail.folders.length && !detail.requests.length && <div className="muted" style={{ padding: '6px 8px', fontSize: 12 }}>Empty. Send a request and save it here, or import a Postman collection.</div>}
        </div>
      )}
    </div>
  );
}

type TreeProps = {
  parentId: string | null;
  folders: Folder[];
  requests: SavedRequest[];
  activeRequestId: string | null;
  canWrite: boolean;
  onOpen: (r: SavedRequest) => void;
  onDeleteRequest: (id: string) => void;
  onDeleteFolder: (id: string) => void;
  onRenameFolder: (id: string, name: string) => Promise<void>;
  onAddFolder: (id: string) => void;
};

function FolderNode({ folder, ...rest }: TreeProps & { folder: Folder }) {
  const [open, setOpen] = useState(true);
  const [renaming, setRenaming] = useState(false);
  const [name, setName] = useState(folder.name);
  const { canWrite } = rest;
  return (
    <li>
      {renaming ? (
        <form
          className="apic-toolbar apic-tree-rename"
          onSubmit={(e) => {
            e.preventDefault();
            if (!name.trim()) return;
            void rest.onRenameFolder(folder.id, name.trim()).then(() => setRenaming(false));
          }}
        >
          <input className="input apic-grow" value={name} onChange={(e) => setName(e.target.value)} aria-label={`New name for the folder ${folder.name}`} autoFocus onKeyDown={(e) => e.key === 'Escape' && setRenaming(false)} />
          <button type="submit" className="btn btn-small btn-primary" disabled={!name.trim()}>
            Rename
          </button>
        </form>
      ) : (
        <div className="apic-tree-item">
          <button type="button" className="apic-tree-row apic-folder" aria-expanded={open} onClick={() => setOpen((v) => !v)} title={folder.name}>
            <span className="apic-caret" aria-hidden="true">
              ▸
            </span>
            <span className="apic-tree-name">{folder.name}</span>
          </button>
          {canWrite && (
            <>
              <button type="button" className="ghost-btn apic-tree-action" onClick={() => rest.onAddFolder(folder.id)} title="Add a subfolder" aria-label={`Add a folder inside ${folder.name}`}>
                +
              </button>
              <button
                type="button"
                className="ghost-btn apic-tree-action"
                onClick={() => {
                  setName(folder.name);
                  setRenaming(true);
                }}
                title="Rename"
                aria-label={`Rename ${folder.name}`}
              >
                ✎
              </button>
              <button
                type="button"
                className="ghost-btn apic-tree-action"
                onClick={() => {
                  if (window.confirm(`Remove the folder "${folder.name}" and everything in it?`)) rest.onDeleteFolder(folder.id);
                }}
                title="Remove"
                aria-label={`Remove ${folder.name}`}
              >
                ×
              </button>
            </>
          )}
        </div>
      )}
      {open && <Tree {...rest} parentId={folder.id} />}
    </li>
  );
}

function Tree(props: TreeProps) {
  const { parentId, folders, requests, activeRequestId, canWrite, onOpen, onDeleteRequest } = props;
  const items: Array<{ position: number; name: string; node: React.ReactNode }> = [];
  for (const folder of folders.filter((f) => f.parentId === parentId)) {
    items.push({ position: folder.position, name: folder.name, node: <FolderNode key={`f-${folder.id}`} {...props} folder={folder} /> });
  }
  for (const request of requests.filter((r) => r.folderId === parentId)) {
    items.push({
      position: request.position,
      name: request.name,
      node: (
        <li key={`r-${request.id}`} className="apic-tree-item">
          <button type="button" className="apic-tree-row" aria-current={request.id === activeRequestId ? 'true' : undefined} onClick={() => onOpen(request)} data-testid="apic-tree-request" title={`${request.name}\n${request.url}`}>
            <span className={`apic-method apic-method-${request.method}`}>{request.method}</span>
            <span className="apic-tree-name">{request.name}</span>
          </button>
          {canWrite && (
            <button
              type="button"
              className="ghost-btn apic-tree-action apic-tree-remove"
              onClick={() => {
                if (window.confirm(`Remove the saved request "${request.name}"?`)) onDeleteRequest(request.id);
              }}
              title="Remove"
              aria-label={`Remove ${request.name}`}
            >
              ×
            </button>
          )}
        </li>
      ),
    });
  }
  items.sort((a, b) => a.position - b.position || a.name.localeCompare(b.name));
  if (!items.length) return null;
  return <ul className="apic-tree">{items.map((i) => i.node)}</ul>;
}
