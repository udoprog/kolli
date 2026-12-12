A package used to test reading ones which kolli didn't write, with the files in
it. `native.msi` has an embedded cabinet compressed with MSZIP and was made by
`wixl` 0.106.73 of [msitools](https://gitlab.gnome.org/GNOME/msitools), in this
directory:

    wixl -a x64 -o native.msi native.wxs
