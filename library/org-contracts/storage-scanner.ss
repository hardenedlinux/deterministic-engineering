;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;; SPDX-License-Identifier: LGPL-2.1-or-later

;;; Pure Scheme Deep Storage-Durability Subdomain Scanner (`storage-durability`).
;;; Emits only contract-registered `STOR-P2-*` Rule-IDs checked by `types.ss`.
;;; Zero I/O, zero `eval`, skips Rust inline `#[cfg(test)]` / `#[test]` scopes.
(import (only-in :clan/poo/object .o)
        (only-in :gerbil/core string-contains)
        (only-in :std/string/misc string-trim))

(export scan-file-storage-hotspots)

(def (non-empty-str? v) => :boolean
  (if (and (string? v) (> (string-length v) 0)) #t #f))

(def (str-has? hay needle) => :boolean
  (if (and (non-empty-str? hay)
           (non-empty-str? needle)
           (string-contains hay needle))
    #t
    #f))

(def (str-has-ci? hay needle) => :boolean
  (if (and (non-empty-str? hay)
           (non-empty-str? needle)
           (string-contains (string-downcase hay) (string-downcase needle)))
    #t
    #f))

(def (str-has-any? hay (needles :- :list))
  (let loop ((xs needles))
    (cond
     ((null? xs) #f)
     ((str-has? hay (car xs)) #t)
     (else (loop (cdr xs))))))

(def (str-has-any-ci? hay (needles :- :list))
  (let loop ((xs needles))
    (cond
     ((null? xs) #f)
     ((str-has-ci? hay (car xs)) #t)
     (else (loop (cdr xs))))))

(def (take-chars (str :- :string) (n :- :fixnum)) => :string
  (if (<= (string-length str) n) str (substring str 0 n)))

(def (count-char (str :- :string) (ch :- :char))
  (let ((len (string-length str)))
    (let loop ((i 0) (cnt 0))
      (if (>= i len)
        cnt
        (loop (+ i 1) (if (char=? (string-ref str i) ch) (+ cnt 1) cnt))))))

(def (durable-state-path? path)
  (str-has-any-ci?
   (or path "")
   '("storage" "store" "persist" "checkpoint" "snapshot" "ledger"
     "journal" "wal" "manifest" "state" "metadata" "vault" "config")))

(def (wal-or-journal-path? path)
  (str-has-any-ci? (or path "") '("wal" "journal" "commitlog" "binlog" "write_ahead")))

(def (rust-test-attr? (code :- :string))
  (or (str-has? code "#[cfg(test)]")
      (str-has? code "#[test]")
      (str-has? code "#[tokio::test")))

(def (mk-stor-hotspot (path :- :string) (line :- :fixnum) (lang :- :string) (rule-id :- :string) (de-module :- :string) (excerpt :- :string) (in-focus? :- :boolean))
  (.o (kind := 'deterministic-engineering.adp-hotspot.v1)
      (path := path)
      (line := line)
      (language := lang)
      (rule-id := rule-id)
      (pathology := "P2-misplaced")
      (severity := "high")
      (de-module := de-module)
      (subdomain := "storage-durability")
      (profile := "de/profile/storage-durability")
      (excerpt := (take-chars (string-trim excerpt) 120))
      (in-focus? := in-focus?)))

(def (window-has-any-ci? (vec :- :vector) (start :- :fixnum) (end :- :fixnum) (needles :- :list))
  (let ((lo (max 0 start))
        (hi (min (- (vector-length vec) 1) end)))
    (let loop ((k lo))
      (cond
       ((> k hi) #f)
       ((str-has-any-ci? (vector-ref vec k) needles) #t)
       (else (loop (+ k 1)))))))

(def (scan-file-storage-hotspots (path :- :string) (lang :- :string) (raw-vec :- :vector) (stripped-vec :- :vector) (in-focus? :- :boolean))
  (if (not (durable-state-path? path))
    '()
    (let ((n (vector-length stripped-vec))
          (depth 0)
          (test-pending? #f)
          (test-depth #f)
          (hits '())
          (wal-checked? #f))
      (def (emit! (idx :- :fixnum) (rid :- :string) (mod :- :string))
        (set! hits
              (cons (mk-stor-hotspot path (+ idx 1) lang rid mod (vector-ref raw-vec idx) in-focus?)
                    hits)))
      (let loop ((i 0))
        (when (< i n)
          (let* ((code (string-trim (vector-ref stripped-vec i)))
                 (opens (count-char code #\{))
                 (closes (count-char code #\})))
            (when (and (equal? lang "rust") (not test-depth) (rust-test-attr? code))
              (set! test-pending? #t))
            (when (and test-pending? (> opens 0))
              (set! test-depth depth)
              (set! test-pending? #f))
            (let ((in-test? (and test-depth (>= depth test-depth))))
              (when (not in-test?)
                (when (or (and (equal? lang "rust")
                               (str-has-any? code '("std::fs::write(" "fs::write(")))
                          (and (equal? lang "go")
                               (str-has? code "os.WriteFile("))
                          (and (equal? lang "python")
                               (str-has? code "open(")
                               (str-has-any? code '("\"w\"" "'w'" "\"wb\"" "'wb'"))))
                  (when (and (not (str-has-any-ci? code '("tmp" "temp" ".part" ".staging")))
                             (not (window-has-any-ci? stripped-vec (- i 4) (+ i 8)
                                                      '("rename(" "os.replace(" "NamedTemporaryFile" "tempfile" "persist("))))
                    (emit! i "STOR-P2-NON-ATOMIC-WRITE" "storage-atomic-persistence-fsync")))
                (when (or (and (equal? lang "rust")
                               (str-has-any? code '("std::fs::rename(" "fs::rename(")))
                          (and (equal? lang "go")
                               (str-has? code "os.Rename("))
                          (and (equal? lang "python")
                               (str-has-any? code '("os.replace(" "os.rename("))))
                  (when (not (window-has-any-ci? stripped-vec (- i 15) i
                                                 '("sync_all" "sync_data" "fsync" ".Sync()" "fdatasync")))
                    (emit! i "STOR-P2-MISSING-FSYNC" "storage-atomic-persistence-fsync")))
                (when (and (not wal-checked?)
                           (wal-or-journal-path? path)
                           (str-has-any-ci? code '("replay" "recover" "read_record" "next_frame")))
                  (set! wal-checked? #t)
                  (when (not (window-has-any-ci? stripped-vec 0 (- n 1)
                                                 '("crc" "checksum" "sha256" "blake3" "xxhash" "digest")))
                    (emit! i "STOR-P2-WAL-UNCHECKED-TAIL" "storage-wal-crash-recovery")))))
            (set! depth (max 0 (+ depth (- opens closes))))
            (when (and test-depth (<= depth test-depth) (> closes 0))
              (set! test-depth #f)))
          (loop (+ i 1))))
      (reverse hits))))
