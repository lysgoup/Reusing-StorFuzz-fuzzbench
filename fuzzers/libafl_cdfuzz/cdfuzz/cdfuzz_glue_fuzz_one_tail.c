
  ret_val = 0;

abandon_entry:

  splicing_with = -1;

  if (in_buf != orig_in) ck_free(in_buf);
  ck_free(orig_in);
  ck_free(out_buf);

  return ret_val;

}
