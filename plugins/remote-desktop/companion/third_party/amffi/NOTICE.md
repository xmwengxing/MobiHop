# amffi: attribution and local patch

This directory vendors `amffi` 0.1.0, published on crates.io under the MIT license
(see `LICENSE.txt`). Upstream repository: <https://github.com/AlsoSylv/amffi>.

## Local patch

The crates.io release declares an optional `windows` 0.62 dependency for two
convenience methods in `src/core/context.rs`. MobiHop already depends on a newer
`windows` ecosystem for its own Direct3D work, and keeping a second 0.62 tree is
unnecessary. This copy removes the `windows` dependency and those two helpers
(`AMFContext::init_dx11` and `AMFContext::create_surface_from_dx11_native`),
adding `AMFContext::init_dx11_default` (null device, letting AMF create its own
D3D11 device) which the companion calls instead. The optional `ash`/`opencl3`
bindings (unused by MobiHop) are also dropped from the manifest. The raw AMF
vtables and all other bindings are unchanged.

License and copyright text are preserved verbatim in `LICENSE.txt`.