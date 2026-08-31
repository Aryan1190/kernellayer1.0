declare const chrome: {
  runtime: {
    getURL(path: string): string;
    sendMessage(message: unknown): Promise<unknown>;
    onMessage: {
      addListener(
        listener: (
          message: unknown,
          sender: unknown,
          sendResponse: (response: unknown) => void
        ) => boolean | void
      ): void;
    };
  };
  tabs: {
    get(tabId: number): Promise<{
      id?: number;
      url?: string;
      title?: string;
      windowId?: number;
    }>;
    create(createProperties: { url: string; windowId?: number }): Promise<{
      id?: number;
    }>;
    query(queryInfo: {
      active?: boolean;
      currentWindow?: boolean;
      lastFocusedWindow?: boolean;
    }): Promise<
      Array<{
        id?: number;
        url?: string;
        title?: string;
        windowId?: number;
      }>
    >;
    sendMessage(tabId: number, message: unknown): Promise<unknown>;
    captureVisibleTab(
      windowId?: number,
      options?: { format?: "jpeg" | "png"; quality?: number }
    ): Promise<string>;
    update(tabId: number, updateProperties: { url: string }): Promise<unknown>;
    onRemoved: {
      addListener(listener: (tabId: number) => void): void;
    };
  };
  downloads: {
    download(options: {
      url: string;
      filename: string;
      saveAs?: boolean;
    }): Promise<number>;
  };
  scripting: {
    executeScript(details: {
      target: { tabId: number };
      files: string[];
    }): Promise<unknown>;
  };
  storage: {
    local: {
      get(keys?: string[]): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
    };
  };
};
declare const browser: { runtime: typeof chrome.runtime } | undefined;
