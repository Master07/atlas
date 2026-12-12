# Example: a draft pull request body (P5)

    Fixes #42

    ## What changed
    `paginate` computed the last page's end index with `size - 1`, so a list whose length is an exact multiple
    of `size` lost its final item. The end index is now `start + size`, capped at the list's length.

    ## Reproduce
    python -m pytest -q tests/test_paging.py::test_last_item_kept_on_exact_multiple

    ## Test output before
    1 failed in 0.04s

    ## Test output after
    python -m pytest -q
    128 passed in 1.92s

    ## Risk notes
    Only the end-index calculation changed. Tested locally on SQLite.
