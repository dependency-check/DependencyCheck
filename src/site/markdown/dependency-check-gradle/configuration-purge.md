Gradle Plugin Tasks: Purge
====================

Deletes the local copy of the NVD. This is used to force a refresh of the data.

Note that the purge only deletes the local data stored in `data.directory`. If an external database is configured
using `data.connectionString`, the purge does not modify that database.

## Tasks

| Task                                                     | Description                                                                     |
|----------------------------------------------------------|---------------------------------------------------------------------------------|
| [dependencyCheckAnalyze](configuration.html)             | Runs dependency-check against the project and generates a report.               |
| [dependencyCheckAggregate](configuration-aggregate.html) | Runs dependency-check against a multi-project build and generates a report.     |
| [dependencyCheckUpdate](configuration-update.html)       | Updates the local cache of the NVD data from NIST.                              |
| dependencyCheckPurge                                     | Deletes the local copy of the NVD. This is used to force a refresh of the data. |

## Configuration

```groovy
buildscript {
    repositories {
        mavenCentral()
    }
    dependencies {
        classpath 'org.owasp:dependency-check-gradle:${project.version}'
    }
}
apply plugin: 'org.owasp.dependencycheck'
```

```bash
$ gradle dependencyCheckPurge
```

| Property    | Description                                                                                                  | Default Value |
|-------------|--------------------------------------------------------------------------------------------------------------|---------------|
| failOnError | Fails the build if the local data cannot be purged, including when there is no local database to delete.     | true          |

#### Example

```groovy
dependencyCheck {
    failOnError = true
}
```

### Advanced Configuration

The following properties can be configured in the dependencyCheckPurge task. However, they are less frequently changed.

| Config Group | Property  | Description                                                                              | Default Value                        |
|--------------|-----------|------------------------------------------------------------------------------------------|--------------------------------------|
| data         | directory | Sets the data directory to hold SQL CVEs contents. This should generally not be changed. | ~/.gradle/dependency-check-data/11.0 |

#### Example

```groovy
dependencyCheck {
    data.directory = 'd:/nvd'
}
```
