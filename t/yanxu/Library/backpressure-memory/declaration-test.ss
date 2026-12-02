;;; SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
;;;
;;; SPDX-License-Identifier: LGPL-2.1-or-later

(import :std/test
        (only-in :tao3k/yuanxu/testing yuanxu-test-case) :clan/poo/object
        (only-in :clan/poo/type validate element?)
        "../../../../types.ss"
        "../../../../library/backpressure-memory/types.ss"
        "../../../../library/backpressure-memory/objects.ss")
(export library-declaration-test)
(def library-declaration-test
 (test-suite "Library-owned declaration metadata and Generic model"
  (yuanxu-test-case "version comes from the actual expected family Contract"
   (def checked (validate (.get BackpressureModelContract value-contract) BackpressureModel))
   (check-equal? (eq? (.get checked contract) BackpressureModelContract) #t)
   (check-equal? (eq? (.get checked declaration-contract) BackpressureDeclarationContract) #t)
   (check-equal? (.get checked contract declaration-contract contract-version) "V1")
   (check-equal? (.slot? checked 'contract-version) #f)
   (check-equal? (.get checked revision) "ownership-budget/v1"))
  (yuanxu-test-case "a submitted generation or descriptor cannot choose validation"
   (check-exception (validate (.get BackpressureModelContract value-contract)
     (.cc BackpressureModel 'contract-version "V2")) error?)
   (check-exception (validate (.get BackpressureModelContract value-contract)
     (.cc BackpressureModel 'contract (.cc BackpressureModelContract 'identity 'forged))) error?)
   (check-exception (validate (.get BackpressureModelContract value-contract)
     (.cc BackpressureModel 'declaration-contract
       (.cc BackpressureDeclarationContract 'contract-version "V2"))) error?))
  (yuanxu-test-case "native closed shape refuses unknown fields without forcing them"
   (def touched 0)
   (.def (Wrong @ BackpressureModel)
    typo: (begin (set! touched (+ touched 1)) (error "unknown getter forced")))
   (check-exception (validate (.get BackpressureModelContract value-contract) Wrong) error?)
   (check-equal? touched 0))
  (yuanxu-test-case "semantic revision is independent; Generic parent and role remain constrained"
   (def changed (.cc BackpressureModel 'revision "ownership-budget/qualified-fixture"))
   (def checked (validate (.get BackpressureModelContract value-contract) changed))
   (check-equal? (.get checked contract declaration-contract contract-version) "V1")
   (check-exception (validate (.get BackpressureModelContract value-contract)
     (.cc BackpressureModel 'parent BackpressureModel)) error?)
   (check-exception (validate (.get BackpressureModelContract value-contract)
     (.cc BackpressureModel 'role 'policy)) error?))
  (yuanxu-test-case "BUG-R58: LibraryScopeType .element? rejects diverged config/entry associations and LibrarySafeRelativePath blocks escapes"
   (def scope-vc (.get BackpressureScopeContract value-contract))
   (check-equal? (element? scope-vc BackpressureScopeExports) #t)
   (def diverged-entry (.cc BackpressureModel 'revision "diverged/v2"))
   (def diverged-scope (.cc BackpressureScopeExports 'entry diverged-entry))
   (check-equal? (element? scope-vc diverged-scope) #f)
   (check-exception (validate scope-vc diverged-scope) error?)
   (check-equal? (element? LibrarySafeRelativePath "docs/figure.png") #t)
   (check-equal? (element? LibrarySafeRelativePath "../escape.png") #f)
   (check-equal? (element? LibrarySafeRelativePath "a\\b.png") #f)
   (check-equal? (element? LibrarySafeRelativePath "C:/evil.png") #f)
   (check-equal? (element? LibrarySafeRelativePath "-flag.png") #f))))
