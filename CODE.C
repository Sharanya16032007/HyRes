/*
 * Structure-Based Vulnerability Analysis Tool
 * Educational C implementation inspired by the paper's RQ3 discussion.
 *
 * IMPORTANT:
 * This program analyzes manually entered memory-access observations.
 * It does NOT parse executable binaries, recover real C structs from machine
 * code, or reproduce the complete HyRES framework.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MAX_ACCESS 100
#define MAX_FIELDS 100
#define MAX_STRUCTURE_SIZE 4096
#define MAP_LIMIT 64

typedef struct {
    int offset;
    int size;
    char operation; /* R = read, W = write */
} MemoryAccess;

typedef struct {
    int offset;
    int size;
} CandidateField;

static MemoryAccess accesses[MAX_ACCESS];
static CandidateField fields[MAX_FIELDS];
static int structureSize = 0;
static int accessCount = 0;
static int fieldCount = 0;
static int structureEntered = 0;

/* ---------- Utility functions ---------- */

static void clearInputLine(void) {
    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF) {
        /* discard remaining input */
    }
}

static int readInteger(const char *prompt, int *value) {
    printf("%s", prompt);
    if (scanf("%d", value) != 1) {
        printf("Invalid input. Please enter a whole number.\n");
        clearInputLine();
        return 0;
    }
    clearInputLine();
    return 1;
}

static int isOutOfBounds(int offset, int size, int totalSize) {
    /* The subtraction form avoids offset + size integer overflow. */
    if (offset < 0 || size <= 0 || offset >= totalSize) {
        return 1;
    }
    return size > totalSize - offset;
}

/* ---------- Input functions ---------- */

static void enterStructureDetails(void) {
    int size;

    if (!readInteger("Enter total structure size in bytes: ", &size)) {
        return;
    }

    if (size <= 0 || size > MAX_STRUCTURE_SIZE) {
        printf("Structure size must be between 1 and %d bytes.\n",
               MAX_STRUCTURE_SIZE);
        return;
    }

    structureSize = size;
    structureEntered = 1;
    accessCount = 0;
    fieldCount = 0;

    printf("\nStructure size saved: %d bytes\n", structureSize);
    printf("Previous memory-access observations have been cleared.\n");
}

static void enterMemoryAccesses(void) {
    int count;
    int i;

    if (!structureEntered) {
        printf("Enter the structure size first.\n");
        return;
    }

    if (!readInteger("How many memory accesses do you want to enter? ",
                     &count)) {
        return;
    }

    if (count <= 0 || count > MAX_ACCESS) {
        printf("Enter a count between 1 and %d.\n", MAX_ACCESS);
        return;
    }

    accessCount = 0;
    fieldCount = 0;

    for (i = 0; i < count; i++) {
        int offset, size;
        char operation;
        int valid = 0;

        printf("\nMemory access %d\n", i + 1);

        while (!valid) {
            if (!readInteger("  Offset (bytes): ", &offset)) {
                printf("  Try this access again.\n");
                continue;
            }

            if (!readInteger("  Access size (bytes): ", &size)) {
                printf("  Try this access again.\n");
                continue;
            }

            printf("  Operation (R = read, W = write): ");
            if (scanf(" %c", &operation) != 1) {
                printf("  Could not read operation. Try again.\n");
                clearInputLine();
                continue;
            }
            clearInputLine();
            operation = (char)toupper((unsigned char)operation);

            if (offset < 0 || offset > 2 * MAX_STRUCTURE_SIZE ||
                size <= 0 || size > MAX_STRUCTURE_SIZE ||
                (operation != 'R' && operation != 'W')) {
                printf("  Invalid entry. Offset must be between 0 and %d, "
                       "size between 1 and %d, and operation R or W.\n",
                       2 * MAX_STRUCTURE_SIZE, MAX_STRUCTURE_SIZE);
                continue;
            }

            valid = 1;
        }

        accesses[accessCount].offset = offset;
        accesses[accessCount].size = size;
        accesses[accessCount].operation = operation;
        accessCount++;
    }

    printf("\nSuccessfully stored %d memory-access observations.\n",
           accessCount);
}

/* ---------- Structure-layout approximation ---------- */

static void recoverCandidateLayout(void) {
    int i, j;

    fieldCount = 0;

    if (accessCount == 0) {
        printf("No memory-access observations are available.\n");
        return;
    }

    /*
     * Educational approximation:
     * observations with the same starting offset are grouped together.
     * The largest observed access size is shown as the candidate region size.
     * This is NOT proof of an actual source-level structure field.
     */
    for (i = 0; i < accessCount; i++) {
        int found = 0;

        for (j = 0; j < fieldCount; j++) {
            if (fields[j].offset == accesses[i].offset) {
                if (accesses[i].size > fields[j].size) {
                    fields[j].size = accesses[i].size;
                }
                found = 1;
                break;
            }
        }

        if (!found && fieldCount < MAX_FIELDS) {
            fields[fieldCount].offset = accesses[i].offset;
            fields[fieldCount].size = accesses[i].size;
            fieldCount++;
        }
    }

    /* Sort candidate regions by offset (simple selection sort). */
    for (i = 0; i < fieldCount - 1; i++) {
        int minIndex = i;

        for (j = i + 1; j < fieldCount; j++) {
            if (fields[j].offset < fields[minIndex].offset) {
                minIndex = j;
            }
        }

        if (minIndex != i) {
            CandidateField temp = fields[i];
            fields[i] = fields[minIndex];
            fields[minIndex] = temp;
        }
    }

    printf("\n========== CANDIDATE STRUCTURE LAYOUT ==========\n");
    printf("Declared structure size: %d bytes\n", structureSize);
    printf("Candidate regions inferred: %d\n\n", fieldCount);
    printf("%-12s %-12s %-12s %-12s\n",
           "Region", "Offset", "Size", "End (exclusive)");

    for (i = 0; i < fieldCount; i++) {
        printf("F%-11d %-12d %-12d %-12d\n",
               i + 1,
               fields[i].offset,
               fields[i].size,
               fields[i].offset + fields[i].size);
    }

    printf("\nNote: These are candidate access regions, not verified C fields.\n");
}

/* ---------- Vulnerability analysis ---------- */

static int analyzeOneAccess(const MemoryAccess *item) {
    return isOutOfBounds(item->offset, item->size, structureSize);
}

static void analyzeMemoryAccesses(void) {
    int i;
    int boundaryIssues = 0;
    int inconsistentGroups = 0;
    int overlapPairs = 0;

    if (!structureEntered || accessCount == 0) {
        printf("Enter a structure size and memory accesses first.\n");
        return;
    }

    printf("\n========== MEMORY-ACCESS ANALYSIS ==========\n");

    for (i = 0; i < accessCount; i++) {
        int out = analyzeOneAccess(&accesses[i]);

        printf("\nAccess %d: %c at offset %d, size %d byte(s)\n",
               i + 1,
               accesses[i].operation,
               accesses[i].offset,
               accesses[i].size);

        if (out) {
            printf("  WARNING: Potential out-of-bounds access.\n");
            boundaryIssues++;
        } else {
            printf("  Result: Access is within the declared structure bounds.\n");
        }
    }

    /* Find different access sizes that start at the same offset. */
    printf("\n========== INCONSISTENT ACCESS CHECK ==========\n");
    for (i = 0; i < accessCount; i++) {
        int j;
        int alreadyReported = 0;

        for (j = 0; j < i; j++) {
            if (accesses[j].offset == accesses[i].offset &&
                accesses[j].size != accesses[i].size) {
                alreadyReported = 1;
                break;
            }
        }

        if (alreadyReported) {
            continue;
        }

        for (j = i + 1; j < accessCount; j++) {
            if (accesses[i].offset == accesses[j].offset &&
                accesses[i].size != accesses[j].size) {
                printf("  Review offset %d: observed sizes %d and %d bytes.\n",
                       accesses[i].offset,
                       accesses[i].size,
                       accesses[j].size);
                inconsistentGroups++;
                break;
            }
        }
    }

    if (inconsistentGroups == 0) {
        printf("  No different access sizes at the same starting offset "
               "were found.\n");
    }

    /* Check whether inferred candidate regions overlap. */
    if (fieldCount == 0) {
        recoverCandidateLayout();
    }

    printf("\n========== CANDIDATE-REGION OVERLAP CHECK ==========\n");
    for (i = 0; i < fieldCount; i++) {
        int j;

        for (j = i + 1; j < fieldCount; j++) {
            int endI = fields[i].offset + fields[i].size;
            int endJ = fields[j].offset + fields[j].size;

            if (fields[i].offset < endJ && fields[j].offset < endI) {
                printf("  F%d and F%d overlap. Review the inferred regions.\n",
                       i + 1, j + 1);
                overlapPairs++;
            }
        }
    }

    if (overlapPairs == 0) {
        printf("  No overlapping candidate regions were found.\n");
    }

    printf("\n========== ANALYSIS SUMMARY ==========\n");
    printf("Structure size: %d bytes\n", structureSize);
    printf("Memory accesses checked: %d\n", accessCount);
    printf("Potential boundary violations: %d\n", boundaryIssues);
    printf("Inconsistent access-size groups: %d\n", inconsistentGroups);
    printf("Overlapping candidate-region pairs: %d\n", overlapPairs);

    if (boundaryIssues > 0) {
        printf("\nRecommendation: inspect the flagged offsets and lengths. "
               "Check bounds before reading or writing memory.\n");
    } else {
        printf("\nNo boundary violation was found in the supplied observations.\n");
    }

    printf("These are static checks on supplied observations, not proof "
           "that the program is secure or vulnerable.\n");
}

/* ---------- Text memory-map visualization ---------- */

static void displayMemoryMap(void) {
    int byteIndex;

    if (!structureEntered || accessCount == 0) {
        printf("Enter structure details and memory accesses first.\n");
        return;
    }

    if (structureSize > MAP_LIMIT) {
        printf("Memory map is limited to %d bytes for readable display.\n",
               MAP_LIMIT);
        printf("Current structure size: %d bytes\n", structureSize);
        return;
    }

    printf("\n========== MEMORY MAP ==========\n");
    printf("Legend: . = not observed, R = read, W = write, X = read/write\n\n");

    for (byteIndex = 0; byteIndex < structureSize; byteIndex++) {
        int i;
        int readSeen = 0;
        int writeSeen = 0;

        for (i = 0; i < accessCount; i++) {
            if (byteIndex >= accesses[i].offset &&
                byteIndex - accesses[i].offset < accesses[i].size) {
                if (accesses[i].operation == 'R') {
                    readSeen = 1;
                } else if (accesses[i].operation == 'W') {
                    writeSeen = 1;
                }
            }
        }

        if (readSeen && writeSeen) {
            printf("X ");
        } else if (readSeen) {
            printf("R ");
        } else if (writeSeen) {
            printf("W ");
        } else {
            printf(". ");
        }

        if ((byteIndex + 1) % 8 == 0) {
            printf("  (bytes %d-%d)\n", byteIndex - 7, byteIndex);
        }
    }

    if (structureSize % 8 != 0) {
        printf("  (last partial row)\n");
    }

    printf("\nOnly accesses that fall within the displayed structure bytes "
           "are shown.\n");
}

/* ---------- Boundary-focused test generation ---------- */

static void runBoundaryTestCases(void) {
    int offsets[4];
    int sizes[] = {1, 2, 4, 8};
    int offsetCount = 0;
    int i, j;
    int total = 0;
    int flagged = 0;

    if (!structureEntered) {
        printf("Enter the structure size first.\n");
        return;
    }

    offsets[offsetCount++] = 0;

    if (structureSize > 1) {
        offsets[offsetCount++] = structureSize - 1;
    }

    offsets[offsetCount++] = structureSize;

    if (structureSize > 2) {
        offsets[offsetCount++] = structureSize - 2;
    }

    printf("\n========== GENERATED BOUNDARY TEST CASES ==========\n");
    printf("These are simulated offset/size checks. They are not executed "
           "against a target binary.\n\n");
    printf("%-8s %-8s %-18s\n", "Offset", "Size", "Expected check");

    for (i = 0; i < offsetCount; i++) {
        for (j = 0; j < 4; j++) {
            MemoryAccess test;
            int out;

            test.offset = offsets[i];
            test.size = sizes[j];
            test.operation = 'R';
            out = analyzeOneAccess(&test);

            printf("%-8d %-8d %-18s\n",
                   test.offset,
                   test.size,
                   out ? "BOUNDARY WARNING" : "Within bounds");

            total++;
            if (out) {
                flagged++;
            }
        }
    }

    printf("\nGenerated test cases: %d\n", total);
    printf("Cases flagged by boundary rule: %d\n", flagged);
    printf("Use these cases to design tests for a real program after "
           "connecting an appropriate test harness.\n");
}

/* ---------- Report generation ---------- */

static void writeReportToFile(void) {
    FILE *fp;
    int i;
    int boundaryIssues = 0;

    if (!structureEntered || accessCount == 0) {
        printf("Enter structure details and memory accesses first.\n");
        return;
    }

    fp = fopen("vulnerability_report.txt", "w");
    if (fp == NULL) {
        printf("Could not create vulnerability_report.txt\n");
        return;
    }

    for (i = 0; i < accessCount; i++) {
        if (analyzeOneAccess(&accesses[i])) {
            boundaryIssues++;
        }
    }

    fprintf(fp, "STRUCTURE-BASED VULNERABILITY ANALYSIS REPORT\n");
    fprintf(fp, "=============================================\n\n");
    fprintf(fp, "Structure size: %d bytes\n", structureSize);
    fprintf(fp, "Number of observations: %d\n\n", accessCount);

    fprintf(fp, "MEMORY ACCESS OBSERVATIONS\n");
    fprintf(fp, "--------------------------\n");
    for (i = 0; i < accessCount; i++) {
        fprintf(fp, "%d. Operation=%c, Offset=%d, Size=%d: %s\n",
                i + 1,
                accesses[i].operation,
                accesses[i].offset,
                accesses[i].size,
                analyzeOneAccess(&accesses[i])
                    ? "POTENTIAL OUT-OF-BOUNDS"
                    : "Within declared bounds");
    }

    fprintf(fp, "\nCANDIDATE STRUCTURE REGIONS\n");
    fprintf(fp, "---------------------------\n");
    if (fieldCount == 0) {
        /* Build candidate regions for the report if not already built. */
        recoverCandidateLayout();
    }

    for (i = 0; i < fieldCount; i++) {
        fprintf(fp, "F%d: offset=%d, size=%d bytes\n",
                i + 1, fields[i].offset, fields[i].size);
    }

    fprintf(fp, "\nSUMMARY\n");
    fprintf(fp, "-------\n");
    fprintf(fp, "Potential boundary violations: %d\n", boundaryIssues);
    fprintf(fp, "\nLIMITATIONS\n");
    fprintf(fp, "This report is based on manually entered memory-access "
                "observations.\n");
    fprintf(fp, "Candidate regions are not verified source-level fields.\n");
    fprintf(fp, "The tool does not parse binaries or reproduce HyRES.\n");

    fclose(fp);
    printf("Report saved successfully as vulnerability_report.txt\n");
}

/* ---------- Main menu ---------- */

int main(void) {
    int choice;

    do {
        printf("\n");
        printf("====================================================\n");
        printf(" STRUCTURE-BASED VULNERABILITY ANALYSIS TOOL\n");
        printf("====================================================\n");
        printf("1. Enter structure details\n");
        printf("2. Enter memory-access observations\n");
        printf("3. Recover candidate structure layout\n");
        printf("4. Analyze memory accesses\n");
        printf("5. Display memory map\n");
        printf("6. Generate boundary-focused test cases\n");
        printf("7. Save detailed report\n");
        printf("8. Exit\n");
        printf("----------------------------------------------------\n");

        if (!readInteger("Enter your choice: ", &choice)) {
            continue;
        }

        switch (choice) {
            case 1:
                enterStructureDetails();
                break;
            case 2:
                enterMemoryAccesses();
                break;
            case 3:
                if (!structureEntered) {
                    printf("Enter structure details first.\n");
                } else {
                    recoverCandidateLayout();
                }
                break;
            case 4:
                analyzeMemoryAccesses();
                break;
            case 5:
                displayMemoryMap();
                break;
            case 6:
                runBoundaryTestCases();
                break;
            case 7:
                writeReportToFile();
                break;
            case 8:
                printf("Thank you for using the tool. Goodbye!\n");
                break;
            default:
                printf("Invalid choice. Select a number from 1 to 8.\n");
        }

    } while (choice != 8);

    return 0;
}
