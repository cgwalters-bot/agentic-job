# Fails unless the only privileged files on the root filesystem are the two
# mapping helpers with their one capability each: no setuid or setgid file.
found=$(find / -xdev -type f -perm /6000; find / -xdev -type f -exec getcap {} +)
expected=$(printf '%s\n' '/usr/bin/newgidmap cap_setgid=ep' '/usr/bin/newuidmap cap_setuid=ep')
if [ "$(echo "$found" | sort)" != "$expected" ]; then
    printf 'FAIL: privileged files other than the mapping helpers:\n%s\n' "$found"
    exit 1
fi
echo "PASS: no setuid or setgid file; only newuidmap and newgidmap have capabilities"
