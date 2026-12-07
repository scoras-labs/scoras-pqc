"""Access groups of a user: nothing here is about key exchange."""


def member_of(user, directory):
    groups = directory.groups_of(user)
    curves = [g.curve for g in groups if g.plotted]
    return groups, curves
