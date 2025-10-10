#!/bin/bash

# Binary File Analysis Script
# Requirements: file, grep, noseyparker, binwalk
echo " _______ _            ____            _     _______                       "
echo "|__| |__| |          | _ \           | |   |__| |__|                      "
echo "   | |  | |__  ___   | |_) | ___  ___| |_     | | ___  __ _ _ __ ___   "
echo "   | |  | '_ \/ _ \  |  _ < / _ \/ __| __|    | |/ _ \/ _\ | |_ \ _ \  "
echo "   | |  | | | | __/  | |_) | __/\__ \ |_      | |  __/ (_| | | | | | | "
echo "   |_|  |_| |_|\___| |____/ \___||___/\__|    |_|\___|\__,_|_| |_| |_| "

analyze_file() {
    local file_path="$1"
    [[ ! -f "$file_path" ]] && echo "Error: $file_path not found" && return

    echo "=== Analyzing: $file_path ==="
    local file_type
    file_type=$(file "$file_path")
    echo "Type: $file_type"
    
    if echo "$file_type" | grep -qi 'executable'; then
        echo "-> Binary detected. Running noseyparker scan..."
        # Run the noseyparker scan on the file content
        np() {
            rm -rf datastore.np
            if ! noseyparker scan "$file_path"; then
                echo "noseyparker scan failed."
                return
            fi
            echo "-> Fetching noseyparker results and extracting metadata..."

            # insert here: Pipe the text results into the AWK filter for extraction
            noseyparker report | awk '
                # State variable to track if we are currently inside a block to be printed
                BEGIN { in_block = 0; }

                # 1. Start processing when "Finding X/Y" is encountered
                /^Finding / {
                    if (in_block == 1) { 
                        print "\n--- End of Previous Finding ---\n" 
                    }
                    
                    # Start printing block
                    in_block = 1;
                    print "\n----------------------------------------\n"
                    print $0
                    next
                }

                # 2. While inside the block, print the current line
                in_block == 1 { 
                    print $0 
                }

                # 3. Stop processing when "Lines:" is encountered
                    /Lines: / {
                    # Print the line before stopping
                    print $0 
                    # Set the state to stop printing
                    in_block = 0;
                    next
                }
                '
            # Check the return code of the whole pipeline (AWK command)
            if [[ $? -eq 0 ]]; then
                echo "Metadata extraction successful."
            else
                echo "Analysis pipeline failed."
            fi
        }
        np
    elif echo "$file_type" | grep -qi 'data'; then
        echo "-> Linux-related file. Running binwalk..."
        binwalk -e "$file_path" > /dev/null 2>&1
         if [[ $? -eq 0 ]]; then
            # Save current directory (script's directory)
            script_dir="$(pwd)"
            # Determine the extracted root directory (relative to the file's directory)
            file_dir=$(dirname "$file_path")
            cd "$file_dir" || { echo "Failed to cd into $file_dir"; return; }
            # Construct the extracted directory name
            extracted_dir="_$(basename "$file_path").extracted"
            if [[ -d "$extracted_dir" ]]; then
            root_dir="$extracted_dir"
            # BusyBox version checker
            found_busybox=$(find "$root_dir" -type f -exec strings {} + 2>/dev/null | grep "BusyBox v" | head -n1)
            if [[ -n "$found_busybox" ]]; then
                echo -n "BusyBox version: "
                echo "$found_busybox"
            fi

            # Embedded passwd files (search for files with 'passwd' in the name)
            passwd_files=$(find "$root_dir" -type f -iname '*passwd*' 2>/dev/null | head -n5)
            if [[ -n "$passwd_files" ]]; then
                echo "Potential password files detected:"
                echo "$passwd_files"
            fi

            # Embedded shadow files
            found_shadow=$(find "$root_dir" -type f -exec grep -E "^root:[x*]?:[0-9]*:" {} + 2>/dev/null | head -n5)
            if [[ -n "$found_shadow" ]]; then
                echo "Potential embedded /etc/shadow file detected:"
                echo "$found_shadow"
            fi

            # Embedded init scripts
            found_init=$(find "$root_dir" -type f -exec grep -E "(init\.d|rc\.d|/etc/init|/etc/rc\.d)" {} + 2>/dev/null | head -n5)
            if [[ -n "$found_init" ]]; then
                echo "Potential embedded init script references detected:"
                echo "$found_init"
            fi

            # Hardcoded private keys
            found_key=$(find "$root_dir" -type f -exec grep "PRIVATE KEY-----" {} + 2>/dev/null)
            if [[ -n "$found_key" ]]; then
                echo "Potential embedded private key detected!"
                echo "$found_key"
            fi
            else
            echo "No extracted directory ($extracted_dir) found for analysis."
            fi
            # Return to the script's original directory
            cd "$script_dir" > /dev/null 2>&1
        else
            echo "binwalk failed."
        fi
        np
    else
        echo "No specific analysis for this file type."
    fi
    echo
}

echo "Analyzing files in current directory..."
#ignores script in directory
for f in *; do
    [[ -f "$f" && "$f" != *.sh ]] && analyze_file "$f"
done
echo "Done"
