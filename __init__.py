"""Pharmacy Fiduciary Commons - Council Engine Tools"""
import os
import sys

_pkg_dir = os.path.dirname(os.path.abspath(__file__))
_exp_dir = os.path.join(_pkg_dir, "experimental")
for _p in (_exp_dir, _pkg_dir):
    if _p not in sys.path:
        sys.path.insert(0, _p)
