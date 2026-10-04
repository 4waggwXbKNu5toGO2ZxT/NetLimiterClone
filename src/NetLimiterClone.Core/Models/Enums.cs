namespace NetLimiterClone.Core.Models;

public enum Direction { Upload, Download, Both }

public enum RuleTargetType { Process, User, System }

public enum RuleAction { Limit, Block, Allow, Priority }

public enum ConnectionDirection { Upload, Download }
