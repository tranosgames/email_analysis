// Entrée des fichiers (rôle de FileHandler.js dans msg-reader) : bouton, glisser-déposer
// plein écran, fichiers passés au lancement. Deux cibles :
// - bureau (Tauri) : dialogue natif et chemins absolus ;
// - web : <input type="file"> et glisser-déposer HTML5.
// Seuls des fichiers sont acceptés : un dossier déposé est refusé et signalé, jamais parcouru.

import { inTauri, initialPaths, openSources, pickPaths, type OpenResult, type WebFile } from "./ipc";
import type { MessageHandler } from "./MessageHandler";

/** Message affiché pour un dossier déposé (même texte que côté bureau, dans main.rs). */
export const FOLDER_REFUSED = "dossier refusé : seuls des fichiers .eml, .msg, .pst ou .ost peuvent être ouverts";

export class FileHandler {
  private overlay = document.getElementById("drop-overlay") as HTMLDivElement;

  constructor(private state: MessageHandler) {}

  async init(): Promise<void> {
    document.getElementById("open-files")?.addEventListener("click", () => this.pick());

    if (inTauri) {
      const { getCurrentWebview } = await import("@tauri-apps/api/webview");
      await getCurrentWebview().onDragDropEvent((event) => {
        const p = event.payload;
        if (p.type === "enter" || p.type === "over") this.overlay.hidden = false;
        else if (p.type === "leave") this.overlay.hidden = true;
        else if (p.type === "drop") {
          this.overlay.hidden = true;
          void this.open(p.paths);
        }
      });
      const initial = await initialPaths();
      if (initial.length) await this.open(initial);
    } else {
      this.initWebDrop();
    }
  }

  private async pick(): Promise<void> {
    if (inTauri) {
      const paths = await pickPaths();
      if (paths.length) await this.open(paths);
      return;
    }
    const input = document.createElement("input");
    input.type = "file";
    input.multiple = true;
    input.accept = ".eml,.msg,.pst,.ost,message/rfc822,application/vnd.ms-outlook";
    input.addEventListener("change", () => {
      const files = [...(input.files ?? [])].map((file) => ({ path: file.name, file }));
      if (files.length) void this.open(files);
    });
    input.click();
  }

  private initWebDrop(): void {
    let depth = 0;
    window.addEventListener("dragenter", (e) => {
      e.preventDefault();
      depth++;
      this.overlay.hidden = false;
    });
    window.addEventListener("dragover", (e) => e.preventDefault());
    window.addEventListener("dragleave", () => {
      depth = Math.max(0, depth - 1);
      if (!depth) this.overlay.hidden = true;
    });
    window.addEventListener("drop", (e) => {
      e.preventDefault();
      depth = 0;
      this.overlay.hidden = true;
      const items = [...(e.dataTransfer?.items ?? [])];
      // webkitGetAsEntry distingue fichiers et dossiers ; les dossiers sont refusés.
      const entries = items.map((i) => i.webkitGetAsEntry()).filter((x): x is FileSystemEntry => !!x);
      void (async () => {
        const files: WebFile[] = [];
        const refused: OpenResult[] = [];
        if (entries.length) {
          for (const entry of entries) {
            if (entry.isFile) {
              const file = await new Promise<File>((res, rej) => (entry as FileSystemFileEntry).file(res, rej));
              files.push({ path: entry.name, file });
            } else refused.push({ kind: "failed", path: entry.name, error: FOLDER_REFUSED });
          }
        } else {
          for (const file of e.dataTransfer?.files ?? []) files.push({ path: file.name, file });
        }
        if (files.length) await this.open(files, refused);
        else if (refused.length) this.state.addResults(refused);
      })();
    });
  }

  async open(sources: string[] | WebFile[], refused: OpenResult[] = []): Promise<void> {
    this.state.lastNotice = "Analyse en cours…";
    this.state.addResults([...refused, ...(await openSources(sources))]);
  }
}
